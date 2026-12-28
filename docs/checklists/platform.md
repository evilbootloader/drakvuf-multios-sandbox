# Web Sandbox Platform — Implementation Checklist and Command Log

> **Status: deployed and serving.** Rewritten 2026-08-29. This file previously
> read *"skeleton only. No web-platform work has started as of 2026-08-07"* and
> *"Current phase: Not started — blocked on M0–M6 and the licensing decision"*,
> which stayed unchanged while the platform was designed, built, deployed,
> tested and migrated to a new host. `CLAUDE.md` routes readers here for
> per-component progress, so that gap was not cosmetic.
>
> **Execution evidence lives in the runbooks, not here.**
> `docs/runbooks/08-deploy-platform-lxc.md` is 3,191 lines of it for the
> original build; `platform-domu.md` covers the rebuild as a Xen PVH domain.
> This file tracks what is done against what is not.

## Project status

| Field | Value |
|---|---|
| Current phase | **M7 delivered and running**; M8 (public hardening) partly done, partly open |
| Job queue technology | **Postgres**, `FOR UPDATE SKIP LOCKED` with head-of-line reservation. Not RQ+Redis — decided 2026-08-21 (DRAFT-041), because the queue and the job records want the same transaction |
| Web framework | **FastAPI**, server-rendered Jinja2 UI, htmx vendored rather than fetched |
| Object store | **Garage** since 2026-10-02 (MinIO before), presigned object-scoped PUT/GET; sample bytes never touch the API's filesystem |
| Runtime | **Xen PVH DomU** since 2026-08-28, at the address in `docs/CURRENT-STATE.md` §1.3, replacing the unprivileged LXC (CT 102) |
| Licensing gate | **Not a blocker for lab work**, and never was. `docs/architecture/licensing.md` says so in its own header: *"This does not block internal lab automation work happening now."* It gates **commercial/paywalled** use, which is an M8+ question |

### Status legend

- [x] Completed and evidenced
- [ ] Not started
- `BLOCKED:` Waiting on a dependency or unresolved fault
- `SKIPPED:` Deliberately excluded, with reason recorded

---

# M7 — Web platform MVP

- [x] **Job schema and the claim query** (#35). Migrations under
  `platform/migrations/`, applied by `migrations/run.py`, which owns the
  transaction and refuses a file whose bytes changed after it was applied.
- [x] **Choose job queue technology** — Postgres, above.
- [x] **Job submission API** (#36): admission, the worker channel, and the
  state machine. `platform/sandbox_platform/routers/`.
- [x] **Multi-OS target selection** — `catalogue.py` refuses to invent a
  package for a target that has never executed, which is why Windows raises
  rather than defaulting to the Linux options.
- [x] **Bucket layout, policy and presigned access** (#37). On Garage
  `platform/garage/provision.sh` is the single re-appliable copy, and the policy
  is nginx's (`platform/garage/objects.conf`); on MinIO, until 2026-10-02, it was
  `platform/minio/provision.sh`.
- [x] **Minimal UI: upload, status, results** (#38). Server-rendered, autoescape
  on, `| safe` greppable. Artifact ZIP downloads implemented and tested here.
- [x] **The Dom0 orchestrator** (#41) — `sandboxd/`, claiming over TLS with
  a token of its own (mutual TLS as well until 2026-09-15), with host-global
  admission instead of fixed clone slots.
- [x] **Live console** — off by default on both ends. Since 2026-10-30 its
  window closes when the trace ends: the clone is destroyed before
  `collecting`, and `enums.CONSOLE_STATES` leaves that state out.
- [ ] **Screenshots (DRAFT-054)** — capture in `sandboxd/screenshots.py`, on by
  default, `docs/architecture/screenshots.md`. Implemented and tested in the
  development container; each box below needs the parked runbook
  `verify-screenshots.md` executed on Dom0.
  - [ ] A filmstrip from the **Ubuntu** guest, for a sample that opens a window.
  - [ ] A filmstrip from the **Android** guest.
  - [ ] A filmstrip from the **Windows** guest.
  - [ ] The same sample traced with and without capture, syscall counts inside
        the known run-to-run spread.
  - [ ] Frames from a run whose guest failed.
  - [ ] Per-frame capture time against the 2 s interval.
  - [ ] The viewer on the deployment: strip, playback, the per-frame download
        arriving wrapped. Implemented and browser-tested here 2026-10-30;
        never deployed.
- [ ] **Drop location, subfolder and command line** (2026-11-01) —
  `sandbox_platform/launch.py`, `sandboxd/guests.py` (`resolve_launch`,
  `argv_make_drop_dir`), `docs/architecture/analysis-pipeline.md`, "Where the
  sample is dropped". Implemented and tested here; every box needs the parked
  runbook `verify-launch-options.md` executed on Dom0.
  - [ ] **Ubuntu**: a sample dropped in `/tmp/<subfolder>` runs from there
        with its arguments as separate argv elements.
  - [ ] **Android**: a native sample in `/data/local/tmp/<subfolder>` with
        arguments.
  - [ ] **Windows**: a sample dropped in a non-default location with a
        subfolder (cmd.exe `mkdir`), plus one command line that keeps the
        delay and one that loses it, and a `.ps1` that keeps it.
  - [ ] How long the subfolder took to appear, against the 20 s
        `DROP_DIR_TIMEOUT`.
- [ ] **Launch command, and a file out of a ZIP or 7z** (2026-12-26) —
  `sandbox_platform/launch.py`, `ui/static/zip.js`, `sevenzip.js`,
  `sandboxd/unpack.py`, `sandboxd/sevenzip.py`,
  `sandboxd/guests.py` (`fill_sample`, `argv_unpack`),
  `docs/architecture/analysis-pipeline.md`, "A launch command, and a file out of
  a ZIP or 7z". Evidence and deployment: `verify-launch-command-and-zip.md`.
  - [x] **Windows**, in clones on Dom0: `rundll32` and `regsvr32` on a DLL; an
        EXE, a `.js` and a `.bat` out of an encrypted ZIP, each finding the DLL
        or EXE beside it.
  - [x] **Ubuntu**, the same: a script called `a $(id) run.sh` out of a ZIP, with
        arguments and with a launch command.
  - [x] **7-Zip on Windows**: a `.7z` with a password, unpacked and started by a
        launch command.
  - [ ] **7-Zip on Ubuntu**: `p7zip-full` is in `make ubuntu_analysis_vm`; the
        image of 2026-11-20 was built before that and has no `7z`.
  - [ ] **Android**: a native ELF out of a ZIP, and one with a launch command.
        Not possible on 2026-12-26: Dom0 has no `state/android_sandbox.bak`.
  - [ ] Deployed: migration 0020, `pycryptodome` in Dom0's virtualenv, one ZIP
        submitted through the form.
- [ ] **Whose rights the sample starts with** (2026-12-26) —
  `sandbox_platform/launch.py` (`RUN_AS`), `sandboxd/guests.py` (`RunAs`,
  `GuestPaths.prepare`), `docs/architecture/analysis-pipeline.md`, "Whose rights
  the sample starts with". Evidence and deployment: `verify-run-as.md`.
  - [x] **Ubuntu**, in clones on Dom0: a script as the user, plain, in a
        subfolder, out of a ZIP and with a launch command.
  - [x] **Ubuntu's root finds the display**, by default: a GTK and an X11
        window on the screenshots, 15 of 15 jobs with the display.
  - [x] **Windows**, the same: an EXE as administrator, plain, with arguments,
        with a launch command, and a script out of a ZIP.
  - [ ] **Android**: only root, as before. Whether it can offer another was not
        looked at.
  - [ ] Deployed: migration 0021, one job of each kind through the form.
- [ ] **Results deleted from Dom0 after upload** (2026-11-01) —
  `stages.Analysis._remove_results`, `SANDBOXD_KEEP_RESULTS`. A completed
  job's directory is gone once `/complete` is accepted; a failed one is kept,
  within the total and the age of `sandboxd/disk.py` (2026-12-24).
  Needs `verify-launch-options.md` Part G on Dom0.
- [ ] **Report tabs, operator's list of 2026-11-14** — Timeline of every
  plugin's records with row numbers, search that moves and marks
  (`sandboxd/postprocessing/plugins/cape_plugin/timeline.py`,
  `platform/sandbox_platform/timeline.py`); per-detection timelines on Network;
  the score; Summary's processes closed until clicked; Dropped naming its
  member of `extracted.zip`; version information once per value; ELF and
  any-file static facts (`cape_plugin/static.py`); 20-row scrolling windows;
  AES-256 downloads by stream-zip (`packaging.py`). Implemented and tested in
  the development container, the timeline writer against the calls logs of two
  real Windows runs (al-khaser: 7.8 M rows in 35 s, 97 MiB). Every box needs
  the deployment:
  - [ ] The platform DomU has the new dependencies (`stream-zip`,
        `pycryptodome`, `stream-unzip`; `docs/DEVELOPING.md` 5.2).
  - [ ] A run postprocessed after the sandboxd deploy uploads
        `timeline.jsonl.gz` and `timeline_index.json` — **Ubuntu**,
        **Android**, **Windows** — and its Timeline tab searches it.
  - [ ] Postprocessing time added on a large Dom0 run, against the 35 s
        measured here.
  - [ ] An ELF sample's Static tab (Ubuntu or Android).
  - [ ] An artifact download opened with 7-Zip where analysts work.
  - [ ] **The score on the jobs row** (0014): migration applied, then
        `cd platform && .venv/bin/python backfill_scores.py --dry-run` and
        without `--dry-run`, its counts recorded; a run completed after the
        sandboxd deploy shows its score in the history list with no backfill.
- [ ] Reuse `[preset.x]`-style per-OS configuration presets.

**Not yet evidenced on the deployment:** artifact ZIP downloads have been
tested in the development container only — and since 2026-11-14 they are
AES-256, which Windows Explorer, macOS Archive Utility and `unzip` cannot open.

# M8 — Public hardening + legal gate

- [x] **AuthN** — **this platform issues its own credentials as of 2026-09-15**
  (DRAFT-061, `docs/runbooks/17-deploy-own-identity.md`). Passwords hashed with
  argon2id, sessions as signed access and refresh tokens, TOTP as a second
  factor, and per-worker tokens on the worker channel in place of one shared
  secret. Cloudflare Access was removed at step 10 and the tunnel kept: it is
  transport, not identity.

  Until then this read "Cloudflare Access at the edge, JWT verified against the
  team domain's JWKS" with a separate mTLS worker channel on 8443. Both are
  gone — 8443 was retired at step 11, and `REQUIRE_ACCESS_JWT`,
  `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` are no longer set on the deployment.
  `access_identity` remains in the code so a future deployment *could* sit
  behind an external provider; nothing here does.
- [x] **Transport security** (#39) — Cloudflare Tunnel outward, an internal CA
  inward. The CA's signing key lives on the operator's workstation and
  deliberately not on the platform: a platform compromise must not be able to
  mint a certificate that Dom0 believes.
- [ ] **A way in without Cloudflare** — nginx on the platform's 443 joins the
  UI, the API and the store into one origin, as the tunnel's ingress rules do
  (`automation/web-front.conf`, installed by `make web_sandbox`). Written and
  tested 2026-12-27 against a real nginx, Garage and Chromium in the
  development container (`platform/tests/test_web_front.py`). **Deployed the same
  day** (`docs/CURRENT-STATE.md` §1.5), and not checked as this box asks:
  tick it when a sample was submitted at `https://<SANDBOX_WEB>` with the tunnel
  stopped.
- [ ] **AuthZ / per-user isolation** (#40) — open, and partly landed.
  Read-path scoping is in the repository as of 2026-09-05: one predicate,
  `auth.visible_to`, in the WHERE clause of every browser read. Publishing
  followed on 2026-09-06 — migration 0007, `POST /jobs/{id}/publish` and
  `/unpublish` gated on `owner = %s` rather than on that predicate, and the UI
  control behind an irreversibility warning. `platform/tests/test_tenancy.py`
  covers both against a second user. **Deployed 2026-09-10** (runbook 16). Its
  EVIDENCE 12-13 has the operator's answers for two identities, reads and
  publishing, typed in without a date or pasted output; the event stream and the
  console socket were not tried there. Left unticked for the operator to judge.

  **Visitors without an account read published analyses** since 2026-12-28 in
  the repository, within `RETENTION_DAYS` and without the downloads
  (`auth.reader_identity`, `platform/tests/test_anonymous.py`;
  `docs/architecture/platform.md`, trust boundaries). Not deployed.

  **Decisions 7 and 8 landed 2026-09-07**, both in migration 0008. Objects
  gain a per-user key prefix, `u/<owner>/<3 hex of job id>/`, taken from the
  row rather than from whoever is asking — the shard bounds directory fan-out
  under one owner for MinIO's listing and lifecycle scan, and is unmeasured
  but cheap now and expensive later. And the runtime quota became a **prepaid
  balance** rather than a rolling window: a `tenants` row per Access identity,
  3600 s granted on first contact, drawn down by
  `worker._charge_for_runtime` when a job reaches a terminal state having had
  a clone. 402 at admission when it is spent, or when the owner's unfinished
  jobs may spend it (2026-12-24). `platform/tests/test_quota.py` and
  `test_unfinished_jobs.py`.

  **A job the platform lost track of is not charged.** `REAP` and `RECONCILE`
  fire because Dom0 crashed, restarted or lost its link, and the platform
  cannot say when the job stopped — `updated_at` is when the sweep noticed, so
  the elapsed time carries 120–150 s of detection lag at minimum and
  unbounded lag for a reconcile. That decision is why the charge lives in the
  worker routes rather than in a trigger.

  **`owner` is NOT NULL as of 0008**, for traceability, so nothing submits
  without an account: `auth.required_identity` answers 403. `visible_to`'s `owner IS NULL` arm is now unreachable
  and kept deliberately; see the docstring there.

  **Decision 3 was deployed 2026-09-06 and REVERSED 2026-09-10.** The browser
  listener bound `127.0.0.1` and `cloudflared` dialled it over TLS on loopback
  (`platform-domu.md` §E4a). It held for four days, and what ended it was the
  live console: `sandboxd` dials that same listener from Dom0, and loopback is
  not reachable across machines, so every trace logged a
  `ConnectionRefusedError`. The listener is back on the LAN address, and
  **the platform's own login is the whole gate** (`REQUIRE_ACCESS_JWT=1` was,
  until 2026-09-15).

  What that costs: attaching to a running clone's console over the LAN needs
  only the bearer token, because the listener asks for no client certificate.

  **DRAFT-061 delivered its half on 2026-09-15** (runbook 17): that bearer
  token is now per worker, issued by `create_worker.py`, stored as a sha256
  and revocable per host with `--rotate`. What it does not do is add a second
  factor — the decision at the head of that runbook dropped Caddy and mTLS, so
  **the worker channel is one factor on the LAN** by choice, and that is
  recorded as a known gap rather than closed.
  The scope check on the SSE stream and the console socket runs once, at
  connect, so it depends on publication being restricted to terminal jobs —
  no connection can be open on a job that is publishable. Relaxing that
  restriction would reopen it; the two rules are coupled.
- [ ] **Rate limiting, abuse controls** — the login path only, and unexercised
  on the deployment. DRAFT-061 shipped per-identity and per-IP throttling with
  lockout and decay in front of argon2, configured at runbook 17 step 3 and
  live since the cut-over removed Access from in front of it. It stays unticked
  for two reasons: **nothing has driven a burst of failed logins at it on this
  host**, so its behaviour under load — and whether `TRUSTED_CLIENT_IP_HEADER`
  picks the right bucket behind cloudflared — is unevidenced (since 2026-12-24
  the header counts only from the machine itself and from
  `TRUSTED_PROXY_ADDRESSES`); and abuse
  controls on submission, which is where the compute is, are not started.
- [ ] **Tenant isolation** — not started; depends on #40.
- [ ] **Egress routing** (#42) — open. Whether analysis traffic goes offline,
  direct, or through an exit of our choosing. See `ideas.md` for the VPN
  research.
- [ ] **Retention** — open (DRAFT-041, DRAFT-022). A 30-day lifecycle rule and
  a 200 GiB bucket quota are applied, but retention is unresolved as *policy*.
- [ ] **Formal legal review** before any external or paying users. The desk
  research in `docs/architecture/licensing.md` is not a substitute, and it
  flags that DRAKVUF's licence text reaches subprocess-orchestration-and-parse
  explicitly.
- [x] **The public web application must never expose privileged Xen operations
  to clients.** Structural, not a control: Dom0 opens every connection and has
  no inbound listener, so there is no path from the web tier to `xl`.

---

## Known gaps carried from the deployment

| Gap | Where it is recorded |
|---|---|
| **Storage capacity is a shared failure domain.** `platform_data` sits in `vg-root/thinpool` alongside the golden images and every clone snapshot; a full pool stops the analysis lab | `docs/architecture/platform.md`, `docs/CURRENT-STATE.md` §1.1 |
| **The console relay's registry is in the API's memory**, so the API has to stay one process: with a second one the two ends of a session could miss each other | `docs/CURRENT-STATE.md` §1.3 |
| **Direct kernel boot**: a guest `apt upgrade` does not change what Xen boots. The kernel must be re-copied to Dom0 by hand | `platform-domu.md` §F2 |
| **Job history and artifacts from before 2026-08-28 are gone** — CT 102's backup was encrypted with a key held only on the erased Proxmox host | `platform-domu.md` FINDING E-1 |
| **`libmagic1t64` is a runtime dependency pip does not install.** `python-magic` is a ctypes wrapper; the LXC template happened to carry libmagic and a debootstrap base does not | `platform-domu.md` FINDING E-4 |

## Testing

Never against the deployment — the `conn` fixture truncates the jobs table.

```bash
scripts/dev-services.sh                        # Postgres + an object store, locally
cd platform && .venv/bin/python -m pytest -q
```

The deployment is verified by the runbooks' `curl` checks and by looking at
the UI.