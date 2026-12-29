# Live console — session model and threat model

> **Status: built, and in use** (`docs/CURRENT-STATE.md` §1.5). This was written
> before the code and deliberately, per DRAFT-056's own PLAN step 1: *"Write the
> threat model first, and get it reviewed before code. This is the one issue
> here where the design decision is the whole risk."* Two parts of it amend the
> draft rather than restate it, and the parts about authentication were brought
> up to date on 2026-12-28.

Letting an analyst see and drive a clone while it runs is the one capability
automation does not replace — CAPTCHAs, password-protected documents,
multi-stage phishing flows, installers that ask a real question. `hidsim`
(DRAFT-055) gets past "is anyone there"; it cannot read a dialog and answer it.

It is also **the largest deliberate widening of attack surface in this
project**. Everything else reads data that already exists. This opens an
interactive channel toward a machine running live malware.

---

## 1. Two contradictions in DRAFT-056, and how they are resolved

### 1.1 The relay direction

The draft's diagram is:

```text
browser ──TLS──> Cloudflare Access ──> platform (FastAPI) ──> Dom0 ──> clone VNC
```

and its DEPLOY section says *"Dom0 needs no new listener: the platform opens
the connection over the LAN."* Those cannot both be true — a connection **to**
Dom0 requires Dom0 to be listening. The draft also promises the console *"stays
bound to Dom0's loopback exactly as now"*, which would make it unreachable from
another machine entirely.

It collides with the deploy runbook as well. Step 5 checks that the platform
**cannot** reach Dom0:

```text
pct exec 102 -- bash -lc 'curl -m 5 -sv https://192.168.1.139/ ; echo "exit=$?"'
* Connection timed out after 5002 milliseconds
exit=28
```

with the stated invariant: *"Dom0 has no inbound listener and the platform must
never acquire a route to it."* DRAFT-056 requires that check to *"still pass
during a live session"* — impossible if the platform dials Dom0.

**Resolved 2026-08-26: Dom0 dials out.** The direction in the diagram is
reversed.

```text
browser ──WS──> platform <──WS── sandboxd ──> 127.0.0.1:59xx
                   │                 │
            pairs the two      dials OUT, exactly as it
            by job_id          already does for /claim
```

`vnclisten` stays `127.0.0.1` in all five `misc/*.cfg`. Dom0 gains no listener.
Step 5 passes unchanged, **during** a session, which is what the draft asked
for and what its own design would have prevented.

This is not a workaround. It is the shape the rest of the system already has:
**cancellation is delivered in a heartbeat response rather than pushed**,
precisely because pushing would need an inbound listener on the machine that
runs malware. A console session is the same problem and gets the same answer.

### 1.2 View-only cannot be enforced without parsing

> **Revised 2026-12-29: the relay reads what a viewer sends until the sample was
> started, and only then moves bytes.** The rest of this section is the decision
> of 2026-08-26, which left that out until something needed it. Audit run 3 did
> (X-21a1ccde82): the console opens with the clone, and preconfig works in that
> clone with injections that believe what the guest answers, on the ground that
> nothing hostile runs in it yet. A viewer who types into a logged-in desktop is
> something hostile. §1.3 is what was built.

The draft asks for two things that conflict:

> - **The relay does nothing but move bytes** — no protocol parsing, no framing
>   logic, no state beyond "which job".
> - **View-only must be enforced on the server.** A client-side flag is a
>   suggestion; the relay is what must drop input frames.

Dropping input frames *is* parsing. And the naive version — refuse to relay
anything browser→clone — does not work either: RFB requires the client to send
`ProtocolVersion`, the security response, `ClientInit`, `SetPixelFormat`,
`SetEncodings`, and a `FramebufferUpdateRequest` **for every frame it wants**.
A view-only client that sends nothing receives nothing.

**Resolved 2026-08-26: view-only is DEFERRED, and the "move bytes only"
property is kept rather than withdrawn.**

View-only exists in DRAFT-056 for one purpose — *"watch a `hidsim` run without
fighting the synthetic pointer"* — and `hidsim` is DRAFT-055, which is not
built. Nothing can request it: `Interaction.AUTOMATIC` raises
`NotImplementedError` in `sandboxd/stages.py`, and the submit form offers no
such control. The parser would be the most security-sensitive code in the
feature, written before anything could use it.

So v1 is interactive-only and the relay does exactly what the draft first
asked: moves bytes between two sockets, parses nothing, holds no state beyond
which job.

A search for an existing library confirmed there is nothing to borrow here:
`asyncvnc` and `vncdotool` are VNC *clients* — they write `KeyEvent` and
`PointerEvent`, they do not parse incoming ones — and `websockify` is
transport-only, which Starlette already provides. Filtering client→server RFB
is a proxy concern that no Python library covers, so it would have to be
written, which is another reason not to write it before it is needed.

**When DRAFT-055 lands, this is what it needs**, recorded now so it is not
re-derived:

| Type | Message | View-only |
|---|---|---|
| 0 | SetPixelFormat | pass |
| 2 | SetEncodings | pass |
| 3 | FramebufferUpdateRequest | pass — without it, no picture |
| **4** | **KeyEvent** | **drop** |
| **5** | **PointerEvent** | **drop** |
| **6** | **ClientCutText** | **drop** — also out of scope entirely |
| 7+ | anything else | **drop, and end the session** |

Two things that filter will have to get right, and that are easy to miss:

- **The handshake is client→server too.** A filter that began parsing messages
  at the first byte would read `RFB 003.008\n` as message type 0x52 and
  desynchronise. The cheapest correct answer is to admit only the shape our own
  clones present — RFB 3.8, security type None, no authentication, which is
  what all five `misc/*.cfg` give since none sets a VNC password — and end the
  session on anything else. A relay that negotiates is a relay with states
  nobody tested.
- **`FramebufferUpdateRequest` (3) must pass.** RFB requires one for every
  frame the client wants, so "drop everything client→server" yields a black
  screen rather than a view-only one.

`ClientCutText` (6) is dropped in **both** modes whenever the filter is
written, because clipboard is out of scope entirely: a separate channel into a
malware VM, not needed to click a button.

### 1.3 Until the sample was started, a viewer watches

`vnc.ViewerInput`, in `sandboxd` and not on the platform: the platform shows
`executing` during the preconfig of a second pass too, and what guards Dom0
belongs on Dom0. The other direction, the picture, is not read at all.

**What goes on** is what the picture needs: the handshake (RFB 3.8, security type
None, one byte of ClientInit), `SetPixelFormat`, `SetEncodings`,
`FramebufferUpdateRequest`. **What is thrown away** is keys (4, and QEMU's own
form 255/0), the pointer (5), clipboard text (6, also with a negative length),
power (250) and `SetDesktopSize` (251). **Anything else ends the relay for that
job**, a wrong length too, and the browser is told.

- **Only whole messages go on, each as long as QEMU takes it to be**
  (`protocol_client_msg` in `ui/vnc.c`, 9.1.0). A filter that disagrees with the
  server about where a message ends lets a key through inside another one. For
  that reason the encoding for extended mouse buttons (-316) is taken out of the
  viewer's list: with it a pointer message has two lengths. A new QEMU is a
  reason to read that function again.
- noVNC's continuous updates (150) and fence (248) are not let through. It sends
  them to a server that offered them; QEMU does not, and ends a session over one.
- What is held is one unfinished message, at most a list of encodings (256 KiB).
  Text that is thrown away is not collected first.

**The input opens when the sample was started, not when DRAKVUF was**: DRAKVUF
injects the sample itself, and that injection trusts the guest like the ones
before it. On Windows the trace names the sample's start, and `_await_trace`
opens the input at that record. On Ubuntu and Android no record does; DRAKVUF
writes its first output after its injection, and the input opens `LAUNCH_DELAY`
(5 s) after that, when the guest's own wait before the sample is over. Where
neither comes, it opens 120 s after DRAKVUF's start
(`timing.CONSOLE_INPUT_AT_MOST`), so that a trace that says nothing does not cost
the console. That last rule is a wait and not a proof. A trace with little in it
is where it applies: DRAKVUF writes to a file in blocks of 4 KiB.

A message that is half received at that moment is finished under the old rule. From
then on the relay moves bytes, clipboard text among them. Each run of a second pass
has a session of its own and begins closed.

---

## 2. The session model

### 2.1 Lifetime

> **Revised 2026-09-05.** This section said "only while the job is
> `executing`", and the relay's lifetime, the reaper and the UI all agreed with
> it. The real constraint was never the trace: the relay ends at a VNC port
> QEMU serves for a live **clone**, so the window is the domain's lifetime.
> Scoping it to the trace hid preconfig — where an injector failure happens and
> where a screen is worth most — for no protection in return.

- **Whenever the clone exists**: `cloning`, `preparing`, `executing`, which is
  exactly `enums.CONSOLE_STATES`. Not before the domain is built, and not after
  `stages._destroy` destroys it — which since 2026-10-30 is **when the trace
  ends, before `collecting`**, so neither `collecting` nor `cleaning` has a
  domain although the worker still holds the lease through both. Outside that
  window both endpoints refuse, and the session reaper ends what is left.
- **One viewer at a time.** A second concurrent request for the same job is
  refused, not queued. The seat is vacated when a viewer leaves.
- **A viewer may leave and come back** while the analysis is still running.
  Leaving closes that viewing, not the relay: `sandboxd` drops its TCP
  connection to the console on `PEER_GONE` and waits for the next
  `PEER_ATTACHED`. **Each viewing gets a fresh connection**, because RFB state
  lives in the connection — a second viewer handed the first one's stream would
  receive framebuffer updates for a handshake it never performed.
- **Ends when the clone is destroyed.** `sandboxd` stops the relay
  immediately before `_destroy` on every path — right after the trace on
  success, in `run`'s `finally` otherwise — so there is no orphaned relay to
  reap and never a socket pointed at a domain being destroyed.
- **Ends within five seconds of the viewer's session being ended** — by
  signing out anywhere, a new password, or turning the second factor on
  (`_while_signed_in` in `routers/console.py`, 2026-12-29). The socket says who
  it is once, at the handshake; until then whoever had opened a console with a
  copied cookie kept the screen, the input and the only seat until the clone was
  gone. The relay stays, so the owner can open the console again. The hour of
  the access cookie running out does **not** end a viewing: no page renews a
  session, and it would cut off an analyst for having signed in fifty minutes
  ago. What a viewer can gain by that is the rest of one clone.
- **A dropped browser connection does not touch the job**, which completes
  normally. The console is an observer of the analysis, never a participant in
  its lifecycle.

> **CLOSED 2026-12-29: input before the sample runs (a known gap of DRAFT-056).**
> Widening the window had widened what can be *typed* as well as what can be
> watched. `sandboxd` now lets a viewer watch from the clone's first moment and
> act once the sample was started (§1.3).
>
> **The `collecting` half of this gap is closed (2026-10-30).** The window used
> to run through `collecting`, which reached the guest while its artifacts were
> being pulled and could change what was collected after the trace had ended.
> `sandboxd` now destroys the domain before reporting `collecting`, and
> `CONSOLE_STATES` leaves that state out at both ends of the relay.

### 2.2 How a session starts, without Dom0 listening

> **Revised 2026-08-26 after F8.** This section originally described a
> request-driven dial: the operator asks, `sandboxd` learns on its next
> heartbeat, then connects. **That could never have worked.** A session is
> scoped to a job that is `executing` (§2.1), so the panel only appears once
> the trace has begun — and the check for a request happened before it. Every
> request arrived too late to be seen and the browser sat at "Waiting for the
> analysis host…" until the pair timeout.

1. `sandboxd` resolves the clone's VNC port **as soon as the clone exists** —
   the moment `_clone` returns a domid, before egress is applied and before
   preconfig runs — opens an outbound WebSocket to the platform carrying the
   job id and the worker token, and waits.
2. The platform holds that socket, unpaired, for the life of the clone.
3. When the operator opens the panel, the browser's socket is paired with it
   by job id. The **browser** announces itself with `PEER_ATTACHED`, which is
   what tells `sandboxd` to open the TCP connection to `127.0.0.1:<port>` —
   not the dial, because RFB has the server speak first (§F10).
4. When the operator leaves, the browser sends `PEER_GONE`. `sandboxd` closes
   the TCP connection and returns to step 3. **The relay is not torn down**,
   so re-opening a running analysis pairs immediately with a fresh RFB
   connection.

**There is no latency and no request channel.** The cost is that a relay socket
is open for *every* analysis on a host where the console is enabled, watched or
not — which is a real change to §4 and is treated there rather than glossed.
Since 2026-09-05 that socket is open for the clone's whole life rather than the
trace's, which lengthens the exposure §4.1b weighs; the TCP connection into the
guest's console is still opened only while someone is actually watching, which
is the half that mattered.

The two sides therefore wait differently. `sandboxd` holds its end until
the domain is destroyed and survives any number of viewers coming and going. The browser's end
keeps a short timeout, because a human is looking at it and should be told
promptly when nobody is there.

**There is no longer a latency floor for the console** — dialling at trace
start removed it. The heartbeat interval was lowered from 30s to **10s** on
2026-08-26 while the request-driven design was still in place; the change is
kept because it also makes cancellation land sooner and gives the lease twelve
beats instead of four, so a run of failed
beats on a busy platform no longer eats a quarter of the margin each time.

The cost is one small row `UPDATE` per beat per running job -- twelve a minute
at `MAX_CLONES=2`, against a Postgres in the same container.

> **Finding the VNC port: `xenstore-read` is evidenced, `xl list -l` is not.**
> Runbook 09 §B2 (Dom0, 2026-08-26) ran both against a real clone:
>
> ```sh
> xenstore-read /local/domain/<domid>/console/vnc-port   # -> 5900
> xl list -l <domain>      # vnc stanza: only "enable" and "listen"
> ```
>
> with `ss -ltnp` showing QEMU bound to `127.0.0.1:5900`, and the relay then
> ran on that port (§F13). `vnc.resolve_vnc_port` tries xenstore first; its
> `xl list -l` fallback stays **Candidate** — the evidenced output carries no
> port its regexes could match. The screenshots (DRAFT-054,
> `docs/architecture/screenshots.md`) resolve the port the same way.

### 2.3 Where it sits on the page

**Above the tab bar, always present — not a tab.** Decided 2026-08-26.

The tabs are *result* views: Overview, Behaviour, Network, Static, Memory,
Artifacts. Every one of them describes something the run produced, and every
one is read after the fact. A live console is neither — it exists only while
the clone does, and it is the one thing an analyst must not have to go looking
for. A CAPTCHA does not wait for someone to click the right tab.

Making it a tab would also mean losing it on every tab change, which is the
opposite of what an interactive session needs: watch the screen *while*
reading the syscall stream.

```text
  ┌──────────────────────────────────────────┐
  │ sample.exe          state: executing     │
  ├──────────────────────────────────────────┤
  │            ▓▓ live console ▓▓            │   ← here whenever a clone exists
  │            (collapses when not)          │
  ├──────────────────────────────────────────┤
  │ Overview │ Behaviour │ Network │ Static  │   ← the result tabs, unchanged
  ├──────────────────────────────────────────┤
  │  ... tab body ...                        │
  └──────────────────────────────────────────┘
```

It collapses to nothing outside the `executing` window rather than rendering an
empty frame, for the same reason the tab bar dims tabs with no data: a control
that looks available and does nothing reads as a fault.

This sits inside `#job-live`, so the SSE refresh already re-renders it when the
state changes — appearing when the job starts executing and disappearing when
it stops, with no extra wiring.

### 2.4 Interaction is recorded as a fact about the run

A report from an interactive session is **not comparable** to an automated one:
a human made choices that changed what happened. The job records that it was
interacted with, and the report says so.

This is a correctness requirement, not bookkeeping. Two reports that look alike
must not describe different experiments. The flag is set when the first input
message is relayed — not when the session opens, because watching changes
nothing.

---

## 3. What is deliberately not built

- **Clipboard, file transfer, audio.** Each is a separate channel into a
  malware VM and none is needed to click a button. Framebuffer out, input in.
  `ClientCutText` is thrown away until the sample was started; after that the
  relay reads nothing, and a client that sends it reaches QEMU (§1.3).
- **Session recording as an artifact.** Screenshots (DRAFT-054) are the visual
  record.
- **Multi-user viewing.** One session, one viewer.
- **Reconnection.** A dropped session is reopened, not resumed.

---

## 4. Threat model

### 4.1 What the guest can reach

**The RFB server is QEMU in Dom0, not in the guest.** The device model paints
the guest's framebuffer; the guest cannot speak RFB outward. A guest that
wanted to attack a viewer would have to exploit QEMU's VNC server first — and
that is a Dom0 escape, which is a far larger problem than this feature and is
not made worse by it.

What the guest **can** do is control what is drawn. A viewer is looking at
attacker-chosen pixels. That matters for the human, not for the software: no
image can escape a canvas element, but an analyst can be socially engineered by
what a sample chooses to display.

### 4.1b A relay socket is open for every analysis

This is the cost of removing the request channel (§2.2), and it is the largest
change to this document since it was written.

`sandboxd` dials out for **every executing job** on a host where the console is
enabled, whether or not anyone is watching. `console.py` originally argued the
opposite — *"a worker with no browser is a socket into a malware VM's console
with nobody watching it, and the second is the one that matters"* — and the
worker endpoint refused an unprompted dial as *"either a bug or a compromised
Dom0 opening a channel on its own initiative"*.

Both are withdrawn, because the alternative was a feature that could not work.
What bounds it instead:

- **`CONSOLE_ENABLED` is off by default, on both sides.** Its meaning changes
  from "consoles may be requested" to **"this host opens a relay socket per
  analysis"**. That is a coherent thing to switch on deliberately, and a
  coherent thing to leave off.
- The job must have a live clone — `CONSOLE_STATES`, per §2.1. Outside that
  window both endpoints refuse.
- The worker token is still required, on the LAN, over TLS that authenticates
  the platform and not the caller.
- **The dialling worker must hold the job's lease**, checked against
  `jobs.lease_owner` from the `X-Worker-Id` header the rest of the worker
  channel already sends.
- The socket terminates at the platform. Reaching it from outside still needs
  a session of the platform's own (Cloudflare Access until 2026-09-15).
- It closes with the trace, on every path.

> **Amended 2026-08-27, from code review.** Three of the five bullets above
> described intent rather than behaviour, and are now true as written:
>
> - **The Dom0 side was not off by default.** `stages.Config.console_enabled`
>   was `True` with no environment override, so every sandboxd opened a relay
>   socket per analysis and only the platform's own default stopped it
>   reaching anything. It now defaults to `False` and reads
>   `SANDBOXD_CONSOLE_ENABLED`; a host that was serving consoles must set it.
> - **The lease was not checked.** The worker endpoint verified the shared
>   token and the job's state, so any token holder could attach as the WORKER
>   side of another host's job — the bullet added above.
> - **"It closes with the trace, on every path" had two gaps.** A console
>   dialled for a job nobody viewed left `bridge()` blocked in
>   `wait_for_viewer()` with the stop flag unobserved, leaking a thread and a
>   socket per unviewed analysis; and `Registry.end` — documented as "called
>   from teardown" — had no caller anywhere. The stop flag is now watched from
>   the first await, and `maintenance._loop` ends sessions whose job has left
>   `executing`.
>
> Also corrected: when the WORKER left first, which is the normal case, the
> browser was never told. It sat attached to a dead session until the next
> mouse movement failed, which noVNC reports as "Session lost" rather than the
> clean "the analysis finished" message. Both departures are now announced —
> the worker by a `PEER_GONE` control frame, the browser by a normal socket
> close, because its end is noVNC and speaks only RFB.

**How much worse is it, actually?** Less than the paragraph above might
suggest, and the correction is worth making rather than leaving an
overstatement standing.

A standing socket sounds alarming and is mostly not, because of what is on the
other end of it. The relay pumps bytes **only to a paired peer**, and the only
thing that can pair is a browser that opened a console on that job and passed
Cloudflare Access. With no peer the socket sits there doing nothing: it is not
a route to any other endpoint, it cannot enumerate, and it carries no data
until someone authenticated is watching.

So for a compromised Dom0 the marginal gain is: the ability to push chosen
bytes at an operator's browser, once that operator chooses to look. Weighed
against what the worker token already grants it — `/claim`, `/state`,
`/heartbeat`, `/artifacts`, `/complete`, and presigned URLs into the object
store — that is a small addition.

It is not nothing. Feeding hostile RFB to noVNC is a real vector at the
operator's browser, and it is now reachable without anyone having asked for a
session first. But the guest already controls every pixel in that framebuffer,
so an operator opening a console is looking at attacker-chosen content either
way (§4.1).

**What is genuinely different:** one socket and one thread per analysis, and a
slightly shorter path for an attacker who already holds the credential that
matters. Both are acceptable behind a flag that is off by default; neither
would be acceptable if it were on by default, which is why it is not.

### 4.1c The console dial uses the browser listener, and what that implies

The relay pairs two sockets in one process, so both ends of a session must
reach the same one. **There is one listener, on 8000, since 2026-09-15**, for
browsers and for the whole worker channel. Until then there were two, each a
process of its own — mutual TLS on 8443 for the worker channel, 8000 for the
browser — and it had to be the browser's, because a browser cannot present a
client certificate. `SANDBOXD_CONSOLE_API` is from that time: the console's
address, set apart from the rest of the channel's. Both name 8000 now.

**That listener is the internet-facing one**, and until 2026-09-10 the tunnel's
ingress rule for `sandbox.evilbootloader.com` carried no path restriction — so
`/api/v1/worker/*` was reachable through it, gated by the worker token at the
application and by Access at the edge, but **not** by a client certificate the
way 8443 is.

This was pre-existing rather than introduced here: those routes have always
been in the app served on 8000. What changed is that the console now depends on
that listener, so the exposure became worth closing rather than tolerating.

**The fix belonged at the ingress, not in the code** — a path rule that 404s
`^/api/v1/worker(/|$)` at the edge, ahead of the catch-all. `sandboxd` reaches
port 8000 directly over the LAN and is unaffected; nothing on the
internet needs those paths. The browser's own console socket is at
`/api/v1/jobs/{id}/console` and stays routed.

Recorded as F12 in `docs/runbooks/09-verify-sandboxd-and-console.md`, with the
rule and its verification.

> **CLOSED on the deployment, 2026-09-10.** The rule was written on 2026-08-26
> and applied on 2026-09-10, after being confirmed still open earlier the same
> day. `/api/v1/worker/*` now matches a `http_status:404` rule ahead of the
> API catch-all, verified past Access rather than in front of it — an
> anonymous request never reached cloudflared to begin with. Evidence:
> `docs/runbooks/16-deploy-tenancy-and-quota.md`, EVIDENCE F12.
>
> **A "recommended" fix with no evidence block is one nobody applied** — that
> is the lesson worth keeping from the fifteen days in between, and the reason
> it moved to a known gap in the deploy runbook rather than staying as advice
> in a design record.

### 4.2 What a compromised platform can reach

Once a session is open the platform can send bytes toward the clone's console.
That is the feature. It does not widen anything meaningfully: a platform that
is compromised already chooses what samples run and already holds every
credential in the system.

What it **cannot** do, and must never be able to, is initiate. Dom0 dials out;
there is no port on Dom0 for a compromised platform to connect to, and no
route. That is the property step 5 checks and this design preserves.

### 4.3 What a compromised Dom0 can reach

`sandboxd` opening an outbound WebSocket is a new capability for the machine
that runs malware, and it is worth stating plainly. But Dom0 already opens
authenticated outbound connections to this exact endpoint for `/claim`,
`/heartbeat` and artifact upload. The relay adds a socket, not a trust
relationship: the same worker token, the same service.

The relay's own exposure is bounded by section 1.3: it consults a table of message
types and lengths until the sample was started, and moves bytes after that.

### 4.4 Authentication — two sides, two mechanisms

The two halves of a session authenticate differently, and conflating them was
an error in the first draft of this document.

**Browser → platform: a session this platform issued**, inherited because the
endpoint lives on the router that already carries the dependency: a password,
an optional second factor, signed access and refresh tokens, since 2026-09-15.
Cloudflare Access did this before, and is gone; the tunnel that remains is
transport. **No second auth system exists to misconfigure**, which was the
decisive argument against Guacamole: it brings its own user and authentication
model, and two auth systems on one door is how the weaker one gets forgotten.

**Dom0 → platform: the LAN, server-authenticated TLS, and the worker token.**
It does **not** pass through Cloudflare — `sandboxd` reaches the platform
directly on port 8000, over the LAN. Dom0 validates the platform's certificate
against the internal CA (`vnc.py` passes the same `SSLContext` the rest of the
channel uses), and the platform authenticates the caller by the bearer worker
token plus `X-Worker-Id`, which `worker_console` checks against the job's
`lease_owner`. One credential, not two: the listener asks for no client
certificate, and neither does any other part of the worker channel since 8443
was retired.

> **The consequence, stated:** anything holding a host's worker token can attach
> to the console of a clone that host is running, from anywhere on the LAN.
> Tokens are per host and revocable (`create_worker.py --rotate`); a second
> factor is not there, by the decision at the head of
> `docs/runbooks/17-deploy-own-identity.md`.

So the relay socket needs no new credential in either direction. It reuses what
each side already presents:

```text
browser  ──> nginx on 443, or the tunnel ──> platform :8000   (the platform's session)
sandboxd ──> LAN ─────────────────────────> platform :8000   (worker token; server-auth TLS)
```

Stating this precisely matters because the two are easy to blur into "the
relay is authenticated", which would leave the reader unable to tell which
failure removes which protection. A session taken over exposes its owner's
consoles to the internet; a lost worker token exposes that host's to the LAN.
Until F12 (§4.1c) was closed on 2026-09-10 it exposed them to the internet too. They are not the same
incident.

> **Scoped as of #40** (2026-09-05; deployed 2026-09-10, runbook 16).
> Both console routes now resolve the job through `auth.visible_to`: the
> browser socket passes the authenticated user, and someone else's job closes
> with the same `no such job` reason a missing id gets, so the socket cannot
> be used to probe which job ids exist.
>
> **The worker end passes `None` deliberately.** Dom0 is infrastructure rather
> than a tenant and must be able to attach to anyone's job; it is scoped by
> `lease_owner` instead, checked in `worker_console`. Owner-scoping that end
> would break the console for every job Dom0's certificate does not name.

### 4.5 Residual risks, accepted

- **One heartbeat of latency** before a session opens. The cost of not
  listening.
- **The RFB message parser** (§1.3) is the sharpest edge. Bounded by refusing what
  it cannot parse, by holding one message at most, and by reading one direction,
  only until the sample was started.
- **A human driving a live sample makes outbound consequences deliberate**
  rather than incidental — DRAFT-022 applies with force, and `offline` mode
  (DRAFT-057) should be available alongside this.
- **Feature-flagged off by default.** This is the first exception to "Dom0
  never listens" — or rather, the first thing that *would* have been, and is
  not. It should still be switchable off without a redeploy while confidence is
  built.

---

## 4.6 RESOLVED: `hidsim` has never run

**Settled on Dom0 2026-08-26**, from DRAKVUF's own source rather than inference.
`src/main.cpp`:

```c
438:  bool plugin_list[] = {[0 ... __DRAKVUF_PLUGIN_LIST_MAX-1] = 1};
163:  static inline bool enable_plugin(char* _optarg, bool* plugin_list,
167:          disable_all_plugins(plugin_list);
174:          plugin_list[i] = true;
```

Every plugin is enabled by default — but the **first `-a` calls
`disable_all_plugins`** and then enables only what is named. So `-a` is
**restrictive**, and the four plugins the pipeline passes are the only four
that have ever run.

**Nothing to reconcile.** No past Ubuntu or Android trace contains synthetic
mouse input, an operator driving a console is not competing with a synthetic
pointer, and DRAFT-055 starts from zero as its own draft assumes.

Also noted while reading: `-x` / `disable_plugin` exists (`main.cpp:143,733`),
so a plugin can be excluded without re-listing the rest. DRAFT-052 will want it.

---

## 5. What this changes elsewhere

- **`docs/architecture/platform.md`** — the "Dom0 never listens" constraint is
  **not** amended. It survives, which is the point of the reversal in §1.1.
  What it gains is a note that a console session is an outbound socket, so a
  reader does not conclude the constraint was quietly dropped.
- **`misc/*.cfg`** — unchanged. `vnclisten = "127.0.0.1"` stays exactly as it
  is, in all five files.
- **`DRAFT-056`** — amended for both contradictions above.
- **The deploy runbook** — step 5 gains a during-session variant, and it is the
  *same* check rather than a rewritten one.
- **`ui/static/VENDOR.md`** — noVNC as the second vendored file.
