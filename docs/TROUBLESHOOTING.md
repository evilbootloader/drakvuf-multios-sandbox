# Troubleshooting — things that have actually gone wrong

**Every symptom below happened.** Nothing here is anticipated or copied from
upstream documentation. If a failure mode is not in this file, it has not
bitten this project yet.

**Causes are diagnosed unless an entry says otherwise.** 

## How to use this file

**It is organised by symptom, not by subsystem** — by what you saw, not by what
turned out to be wrong. That is the whole point: when something breaks you know
the symptom and nothing else, and every other document here is organised by the
answer.

Each symptom is a `###` heading, so `docs/INDEX.md` carries all of them. Grep
the index for a word from your error and you get the entry and its line number
in one hit.

**What this file is not.** It is not a record of *facts* — for "is this value
still true?" read `docs/CURRENT-STATE.md`, whose §2a/§2b list values that still
look right in old runbooks and are not. It is not a substitute for the
`EVIDENCE` and `FINDING` blocks in `docs/runbooks/`, which are append-only
primary evidence; entries below cite them rather than restate them.

**What stays elsewhere, deliberately.** `CLAUDE.md` keeps its four pitfalls
inline because they are **write-time rules** — things you obey while typing,
not symptoms you look up afterwards. They point here for the full story.

---

# Static checks and the development container

### A script silently used `$PWD` instead of its own directory

**Symptom.** A script in `automation/` resolved repository paths against
wherever it was invoked from. No error, no warning — it simply operated on the
wrong tree.

**Cause.** `${BASH_SOURCE[0]}` evaluates to **empty under `dash`**, and
`automation/` scripts run under `dash`, not `bash` — `/bin/sh` is `dash` on
Dom0. `SCRIPT_DIR` then became the empty string, which resolves to the current
directory, and execution continued normally.

**Fix.** Use `$0`. Write POSIX. Check with `dash -n` **as well as** `bash -n` —
`bash -n` alone parses the file happily.

**Still live.** `network-setup.sh` is the only script left in `automation/` and
this applies to it and to the next one written. Originally found when the C
watcher spawned five worker scripts via `g_spawn_command_line_sync()`; those
were deleted 2026-09-15, the trap was not.

### `shellcheck automation/*.sh` exits 0 on code with unquoted expansions

**Symptom.** A clean shellcheck run on scripts that contain real SC2086 sites.

**Cause.** `.shellcheckrc` disabled `SC1091,SC2086,SC2009` **repository-wide**.
That was a deliberate reviewed baseline (DRAFT-031), not an oversight — the
bare command is what `CLAUDE.md`, `README.md` and `docs/workflow-ci.md` all
tell you to run, and a gate that is red by default gets ignored.

**Largely resolved 2026-09-15, and by deletion rather than by a fix.** Every
SC2086 and SC2009 site lived in `cleanup.sh` and the per-OS trace scripts, which
were deleted with the rest of the launcher pipeline, so both codes were removed
from the baseline and are **live again for every file**. Only `SC1091` is still
disabled, for a `source` path `network-setup.sh` builds at runtime — correct
behaviour, not a finding. The general warning stands: read `.shellcheckrc`
before taking a clean run as clean code.

**Fix.** Read `.shellcheckrc` before reading a clean run as clean code. For new
files, check with `shellcheck --norc <file>`, which applies no exemptions. The
cost is stated in that file: a dangerous new unquoted expansion in a
future per-OS script will **not** be caught until DRAFT-011 lands.

### `severity=warning` in `.shellcheckrc` changes nothing

**Symptom.** Setting a severity floor in the rc file has no effect on output or
exit status, while `disable=` in the same file works.

**Cause.** `severity=` is silently ignored by shellcheck 0.11.0 in rc files.
Measured, not assumed. Only the CLI `-S` flag applies a floor.

**Fix.** Nothing to do — this is why the baseline uses blanket `disable=` lines
rather than the cleaner severity floor. Re-test on a shellcheck upgrade; if it
starts working it is strictly better, because it keeps checks live for code
written after the baseline.

### `git push` refused with `SECRET DETECTED`, and the re-run shows nothing

**Symptom.** The pre-push hook prints `SECRET DETECTED in the working tree.
Re-run for detail:` and a `trufflehog filesystem … --exclude-paths=/tmp/tmp.…`
command. Running that command fails on the exclude file, so the finding is
never seen. 2026-10-21, the first push after trufflehog was installed in the
development container — until then the generic pass had been skipped.

**Cause.** Three things in `scripts/check-secrets.sh`:

- trufflehog's output went to `/dev/null`, and the suggested re-run named the
  exclude list's temp file, which the script's `trap` deletes on exit;
- any non-zero exit read as a finding, so a scanner that crashed would have
  produced the same message;
- the finding itself was a false positive: line 226 of
  `misc/Artifacts/source-manifest.xml`, a public git revision in the BlissOS
  repo manifest. Its line names the `ag-github` remote, and the first 20 hex
  digits of the revision match GitHub's OAuth client id format — 14 unverified
  `GitHubOauth2` hits, all on that line. The history scan does not flag it.

**Fix.** The script now prints each finding as detector and `file:line`, plus
the commit for history — never the value, since CI logs the same run. It tells
a scanner failure (`trufflehog FAILED (exit N) … it was not checked`) apart
from exit 183, a finding, and it excludes that manifest from both scans. To see
the raw result by hand, run `trufflehog filesystem . --results=verified,unknown`
without the exclusions.

### `git push` refused: an unverified `Enigma` secret on line 1 of the cape-community ATT&CK bundle

**Symptom.** Every push is refused by the pre-push hook with one unverified
`Enigma` finding at
`sandboxd/data/cape-community/data/mitre/enterprise_attck_json.json`, line 1.
2026-11-12, once the `cape-community` submodule was checked out in the tree.

**Cause.** The file is MITRE's public ATT&CK bundle, one 31 MB line, and the
detector reads something in it as a key. It is the **submodule's** file: git
here records only the submodule's gitlink, so nothing this repository pushes
contains it — which is also why the history scan never flags it and only the
working-tree scan does.

**Fix.** `bc45ae4`: `scripts/check-secrets.sh` leaves that one path out of the
tree scan, with the reason beside the exclusion. Not `--no-verify`, which
skips the project-specific pass as well.

### `cd platform && .venv/bin/python -m pytest -q` fails or hangs in the dev container

**Symptom.** The command `CLAUDE.md` documents does not work. Postgres refuses
connections, or MinIO-dependent tests error, or the run is killed on timeout.

**Cause.** The dev container starts with the Postgres cluster **down** and MinIO
**not installed**. Neither comes up on its own, and nothing in the repository
brought them up until `scripts/dev-services.sh` existed.

**Fix.** `scripts/dev-services.sh` first. It is idempotent, starts the cluster,
creates `sandbox_platform_test`, starts MinIO with the right environment, and
**reports** what is still missing (`mc`, Chromium) rather than failing. It
installs nothing from the network — it prints the `curl` command for MinIO
instead.

The `sandboxd` suite needs none of this:
`platform/.venv/bin/python -m pytest sandboxd/tests -q`.

### `no test was run, because these rule sets are empty`, or a thousand `sandboxd` tests fail in CI

**Symptom.** The `sandboxd` suite ends at once with that line. Until 2026-12-31
it said nothing of the kind: on GitHub 1,162 tests failed, 56 had errors and
1,021 were skipped, and the same commit passed in the development container.

**Cause.** capa's, Falco's, Elastic's and CAPE's rules under `sandboxd/data/` are
submodules, and a plain clone leaves their folders empty. So did CI's checkout
step, which fetches no submodule unless it is told to.

**Fix.** `git submodule update --init`. In CI, `submodules: true` at the
checkout of the `sandboxd` job; `sandboxd/tests/test_workflows.py` fails when it
goes missing.

### `test_a_client_that_does_not_read_its_answer_is_closed` fails now and then: `assert 30 >= (11 + 20)`

**Symptom.** One platform test, on GitHub, in some runs. It reads as if the
server had not accepted one of twenty connections.

**Cause.** The test counted the server's open descriptors: 10 at rest, and 11
while the connection that had just asked whether it is ready was still being
closed. **Most likely all twenty were accepted and the number before was one too
high**: 10 + 20 is the 30 it saw. That is worked out from the numbers. Under load
in the development container the old test failed too, with 11 before, but at its
next check (`30 < 11 + 10`).

**Fix.** Since 2026-12-31 the test counts the server's connections in
`/proc/<pid>/net/tcp`, and waits for each state with a limit. A count of
descriptors also has the files being sent in it, so do not take one for a count
of clients.

### `test_objects.py::test_the_region_is_enforced` fails right after a services restart

**Symptom.** One platform test expects `400 AuthorizationHeaderMalformed` and
gets `200`. It reads as a code regression in whatever you just changed.

**Cause.** MinIO was restarted **without `MINIO_SITE_REGION`**. The two
credentials alone are enough for it to come up and serve every other test, but
with no site region MinIO accepts a signature scoped to any region — the region
is part of the SigV4 signing scope.

**Fix.** Restart MinIO with `MINIO_SITE_REGION` equal to `S3_REGION`, which
`scripts/dev-services.sh` does. Expect **405 passed, 3 skipped** (the 3 are the
`mc` service-account policy tests). A single `test_objects.py` failure right
after a restart is the environment, not the diff.

**`mc admin config get <alias> region` does not reveal this** — it reports empty
for an env-provided value, which is what made the variable look unset in the
first place. See `platform/minio/provision.sh` and runbook `08` §2351.

*Cost when it bit: a false alarm on a `sandboxd` change that touched no platform
code, 2026-08-26.*

### `pull access denied for minio/minio` — CI's platform job dies before pytest

**Symptom.** The `platform` job fails at **Start MinIO** with exit code 125 and
runs in ~48s instead of ~2m. `static`, `secrets` and `sandboxd` are all green.

```
Unable to find image 'minio/minio:RELEASE.2025-09-07T16-13-09Z' locally
docker: Error response from daemon: pull access denied for minio/minio,
repository does not exist or may require 'docker login'
```

**Cause.** **MinIO deleted `minio/minio` from Docker Hub**, between the last
green run on 2026-09-07 and the first red one on 2026-09-15. Nothing in this
repository changed — the image pin has one commit in its whole history.

That message is the generic response to any 401 and would read identically for
a rate limit or an expired login, so diagnose it against the registry rather
than from the text: `hub.docker.com/v2/repositories/minio/minio` answers
`object not found` for the **repository**, not the tag, and `minio/mc` is gone
the same way — while the other 20 repositories in the `minio` namespace are
untouched. A targeted removal, not an outage and not your credentials.

**Fix.** quay.io is MinIO's other official registry and serves the same release
anonymously. One line in `.github/workflows/static-checks.yml`:

```yaml
quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z server /data
```

**`dl.min.io` went with it — every path answers 410.** That was the download
`scripts/dev-services.sh` printed when MinIO was missing, so a rebuilt
development container was given an install command that could not work. It now
points at GitHub's release assets for the same pinned build.

**Do not "fix" this by bumping to a newer release.**
`RELEASE.2025-09-07T16-13-09Z` is the last MinIO release with published
binaries at all; `RELEASE.2025-10-15T17-29-55Z` ships zero assets. Keep CI and
`dev-services.sh` on the same version — a developer whose MinIO differs from
CI's gets failures nobody else can reproduce.

*Cost when it bit: three red runs on 2026-09-15, one of them on `master`.*

### `Recv failure: Connection reset by peer` from 8443

> **The 8443 listener was retired 2026-09-15**, and with it client certificates:
> everything is on 8000. This entry is for a deployment that still has it.

**Symptom.** `curl --cacert ca.crt https://192.168.1.10:8443/healthz` fails with
`curl: (56) Recv failure: Connection reset by peer`. The service is running and
the browser listener on 8000 answers fine, so it reads as the worker channel
being down.

**Cause.** It is not down. **8443 is mutual TLS** — `--ssl-cert-reqs 2` in its
unit — so the server demands a client certificate during the handshake and
resets when the caller offers none. `--cacert` only tells curl whom to *trust*;
it does not present an identity. The reset is the gate working.

**Fix.** Call it the way Dom0 does, with the client certificate:

```bash
curl -sS --cacert /etc/sandboxd/tls/ca.crt \
     --cert /etc/sandboxd/tls/dom0-lab.crt \
     --key  /etc/sandboxd/tls/dom0-lab.key \
     https://192.168.1.10:8443/healthz; echo      # {"status":"ok"}
```

Those paths are Dom0's. On the platform DomU itself there is no client
certificate to present — the CA signing key lives on the workstation and the
platform deliberately holds no ability to mint one — so **this check belongs on
Dom0**, not on the machine serving it.

**The two listeners fail differently, and that is diagnostic.** A reset on 8443
means no client certificate. `Empty reply from server` on 8000 means `http://`
against a TLS listener — a different entry in this file.

*Cost when it bit: one line of a deploy runbook written without `--cert`,
recorded as a failure against a listener that was healthy, 2026-09-10.*

### `ConnectionRefusedError` to `192.168.1.10:8000` from `sandboxd/vnc.py`

> **History.** The API has been one process on the platform's LAN address since
> 2026-09-15, behind its own login. A refusal today means that `sandbox-api` is
> down or `SANDBOXD_CONSOLE_API` names another address than `SANDBOXD_API`.

**Symptom.** Every trace logs a stack trace ending
`ConnectionRefusedError: [Errno 111] Connect call failed ('192.168.1.10', 8000)`
from `vnc.py:368`. **The analysis itself is unaffected** — `ConsoleSession._run`
and `_start_console` both swallow it, by design: the console is an observer of
the run, not a participant. So this is log noise, not a failed job, and the
clone still runs and the trace still completes.

**Cause.** Decision 3 of #40, deployed 2026-09-06 (`platform-domu.md` §E4a),
rebound the browser listener from `192.168.1.10:8000` to `127.0.0.1:8000`. Dom0
is a different machine, so the DomU's loopback is not reachable from it.
`SANDBOXD_CONSOLE_API` still points at the address that worked the day before.

**Do NOT "fix" it by pointing `SANDBOXD_CONSOLE_API` at 8443.** The connection
would succeed and the console would then **hang forever**, which is strictly
worse — a refusal names its cause in one line, a hang reads as infrastructure
trouble and gets retried. The console relay pairs two sockets in an
**in-process registry**, and the browser end arrives on 8000 via cloudflared.
A worker end on 8443 lands in a different uvicorn process, so the two sides can
never meet and both simply wait. That is F11, Dom0 2026-08-26, and it is the
whole reason `Settings.console_api` exists separately from `Settings.api`.

**Fix, taken 2026-09-10: the listener was rebound to the LAN address**, undoing
decision 3. The console works again and the gate is now `REQUIRE_ACCESS_JWT=1`
alone — the loopback bind was defence in depth behind it. Two things that costs,
both being the pre-2026-09-06 state rather than new: a lost `access.conf`
drop-in becomes a config slip on a LAN socket rather than a loopback one, and
the console's worker end on `:8000` has no `--ssl-ca-certs`, so attaching to a
running clone over the LAN is gated by the bearer token alone.

`SANDBOXD_CONSOLE_ENABLED=0` is the alternative if you would rather keep the
loopback bind than have the console. It is the shipped default.

**One other thing not to do.** Routing the browser's console socket to 8443
through cloudflared would put it on the listener where `auth.visible_to` returns
`TRUE` — any Access user could then open any job's console.

**The real fix** is to move the pairing registry out of process; Postgres
`LISTEN`/`NOTIFY` needs no new dependency, since both listeners already hold a
pool. That is a design change and wants its own draft.

*Cost when it bit: a stack trace on a pre-clone test, 2026-09-07, on a
deployment where the console had already been silently broken for a day —
neither §E4a nor `CURRENT-STATE.md` mentioned the console.*

### `curl` from outside returns the expected status and proves nothing

**Symptom.** You add or change a cloudflared ingress rule for
`sandbox.evilbootloader.com`, verify it with an anonymous `curl` from the
internet, and get the status you were hoping for. The rule looks confirmed.

**Cause.** **Cloudflare Access enforces at the edge, before cloudflared is
reached.** An unauthenticated request never touches your ingress rules at all —
it gets a 302 to the Access login page, and `curl -si … | head -1` shows that
302 whether the rule exists, is broken, or was never applied. Runbook 16's F12
check was written as `curl -si …/api/v1/worker/claim # 404` and would have
returned the same 302 before *and* after the fix.
`08-deploy-platform-lxc.md:1886` had already recorded the caveat — "the 302
only proves **Cloudflare** is doing its job" — against a different check.

**Fix.** Verify from past Access, not in front of it: a browser holding a
session, or its `CF_Authorization` cookie in `curl -b`. Then pick a path whose
statuses discriminate. `/api/v1/worker/claim` is POST-only, so a **GET** gives
three distinguishable answers — **404** the ingress rule answered, **405** the
request reached FastAPI so the rule is not in force, **302** Access bounced it
and the test says nothing. A check that returns the same value on success and
failure is not a check.

*Cost when it bit: caught before it bit, 2026-09-10, while filling EVIDENCE
F12 — but the wrong command sat in two runbooks for fifteen days.*

### `tunnel ingress rule` passes green against rules the tunnel is not serving

**Symptom.** `cloudflared tunnel ingress rule <url>` matches exactly the rule
you just added, `tunnel ingress validate` passes, and traffic still reaches the
origin you thought you had blocked.

**Cause.** Both subcommands read `/etc/cloudflared/config.yml` **from disk**.
They report what the rules on the filesystem would do. The running daemon keeps
the ingress it parsed at startup and picks up changes on SIGHUP, so an edit
that was never reloaded leaves the two permanently disagreeing — with the
diagnostic siding with the file.

**Fix.** `systemctl reload cloudflared || systemctl restart cloudflared`, then
verify through the live tunnel rather than against the config. Treat
`ingress rule` as a syntax and ordering check — which it is good at, including
telling you the matched rule's **0-based** index — and never as proof of what
the tunnel is serving.

### The platform test suite destroyed job history

**Symptom.** Running the platform suite anywhere other than the dev container.

**Cause.** Its `conn` fixture runs
`TRUNCATE jobs, worker_pipelines, workers RESTART IDENTITY CASCADE`.
`TEST_DATABASE_URL` defaults to `sandbox_platform_test`, which is safe here and
does not exist on the deployment.

**Fix — and the important half.** It was attempted on the deployment
2026-08-25 and failed with 312 errors *because that database does not exist*.
**The correct response is not to create it.** The deployment is verified by the
runbook's `curl` checks and by looking at the UI. Do not run
`playwright install` there either.

---

# Documentation machinery

### `test_current_state.py` fails after you added or removed a file under `docs/`

**Symptom.** A test unrelated to your change goes red, complaining
`docs/CURRENT-STATE.md` is out of date.

**Cause.** `scripts/gen-current-state.py` counts `docs.rglob("*.md")` off the
**filesystem**, not off git. Any new `.md` under `docs/` — tracked or not,
numbered or not — changes the repository-size table.

**Fix.** Run both generators and commit the result:

```
scripts/gen-current-state.py
scripts/gen-doc-index.py
```

This is also why a runbook is **parked at the repository root** until it has
been executed: moving it into `docs/runbooks/` before it is ready would fail the
suite while the file is still untracked.

### A runbook you know was executed shows `Executed: no`

**Symptom.** The derived table in `docs/CURRENT-STATE.md` §3 reports a runbook
as evidence-free while it visibly contains pasted host output.

**Cause.** `_EVIDENCE_HOSTS` in `scripts/gen-current-state.py` is an explicit
list of hostnames whose shell prompts count as evidence. **A host rename
silently invalidates it**, and the 2026-08-28 migration did exactly that: Dom0
stopped being the nested VM `drakvuf` and became bare-metal `dom0`. Until `dom0`
was added, `12-baremetal-trial.md` counted 7 prompts instead of 32 and
`platform-domu.md` counted **zero**.

**Fix.** Add the host to `_EVIDENCE_HOSTS`. Keep it an explicit list — a bare
`root@\S+` would also match prompts quoted inside prose, examples and findings,
which are not evidence of anything.

### A runbook shows `Executed: yes` but its banner says NOT YET EXECUTED

**Symptom.** A ⚠ in the derived table's Note column.

**Cause.** Status banners are written *before* execution and are frequently
never updated. `09-verify-sandboxd-and-console.md` carried its "NOT YET
EXECUTED" header while containing 44 pasted Dom0 prompts. This is why the banner
gets no vote in the generator — pasted prompts decide.

**Fix.** Correct the banner at the source. The ⚠ is deliberately a nag, not a
tolerated state.

### An empty `EVIDENCE` block, and you concluded the operation never happened

**Symptom.** Reporting something as not done because nothing was pasted.

**Cause.** **Attested is not the same as pasted.** A blank `EVIDENCE` block
means nobody recorded output. It never proves the operation did not occur.

**Fix.** Ask the operator. This produced a wrong review finding on 2026-08-29:
`sandboxd` and end-to-end analysis for both Ubuntu and Android were reported as
"not run since the migration" purely from blank blocks, and all of it had in
fact run. The derived table correctly still reads `no` — that is the table
reporting *recorded evidence*, which is its job — but prose must not upgrade
that into a claim about reality.

### `gen-xen-configs.py --check` passed while the files disagreed

**Symptom.** `sandboxd/config.py` says `xenbr1`, `automation/platform.env` says
something else, and `--check` reports them in agreement. The gate built to catch
exactly this drift reported clean.

**Cause. Stale bytecode.** The generator loaded `config.py` with `importlib`,
which validates its `__pycache__` entry on **`(mtime, size)`**. Two things had
to line up, and both are ordinary:

- The edit was **length-preserving** — `xenbr1` → `xenbr9` is the same size, and
  so is `xenbr1` → `xenbr2`, which an operator would plausibly type.
- The edit landed in the **same filesystem-timestamp second** as the previous
  run, which any edit-then-generate script does.

Python then served the previous compilation, and the generator compared old
values against the current files.

**Fix.** The loader now reads the source and `exec`s it, which touches no cache.
`test_the_generator_does_not_serve_stale_bytecode` pins the behaviour with a
deliberately length-preserving probe.

**The general form is worth carrying:** any tool that loads a config file by
path and then reports agreement can report a *false* agreement. Reproduced
2026-08-31 rather than reasoned about — the drift was visible in `git diff` and
the gate said nothing.

### A cross-reference points at a line that moved

**Symptom.** `some-file.py:141` names a line that is now something else.

**Cause.** Nothing checks prose. Both runbook 11 and 12 cited
`scripts/gen-current-state.py:141` for the `docs.rglob` count; editing the
generator moved it to `:155` and nothing went red.

**Fix.** Prefer naming a **section or function** over a line number when the
target is likely to move. `scripts/check-refs.py` gates the resolvable cases.

---

# Dom0 boot, LVM and GRUB

### `grep -rn 'ubuntu-vg'` came back clean while GRUB still used the old name

**Symptom.** After `vgrename ubuntu-vg vg-root`, a grep across `/etc/fstab`,
`/etc/default/grub`, `/boot/grub/grub.cfg` and `/etc/initramfs-tools/` reported
no remaining references. GRUB still referenced the old VG.

**Cause.** **Device-mapper doubles dashes in VG names.** `grub.cfg` contains
`ubuntu--vg-ubuntu--lv`, and the substring `ubuntu-vg` **does not occur anywhere
in it**. The grep was structurally incapable of matching the one file it most
needed to check — a false negative that reads exactly like a clean result.

**Fix.** Always search for **both spellings**:

```bash
grep -rn 'ubuntu--vg\|ubuntu-vg' /etc/fstab /etc/default/grub \
    /boot/grub/grub.cfg /etc/initramfs-tools/
```

The same escaping bites anything reading `kpartx` or `/dev/mapper` output. It is
the strongest practical argument for **a VG name with no dash in it** — which is
why `vg-root` is worth the rename rather than living with `ubuntu-vg`.

*Source: `docs/runbooks/12-baremetal-trial.md` §D1, CORRECTION block.*

### `update-grub` and `update-initramfs` error on a device that no longer exists

**Symptom.**

```
cryptsetup: ERROR: Couldn't resolve device /dev/mapper/ubuntu--vg-ubuntu--lv
cryptsetup: WARNING: Couldn't determine root device
/usr/sbin/grub-probe: error: failed to get canonical path of `/dev/mapper/ubuntu--vg-ubuntu--lv'
```

**Cause.** Stale references to the pre-rename VG. The tools resolve the root
device by name and the name changed under them.

**Cause, more precisely — and it makes the obvious ordering impossible.**
`grub-probe` resolves `/` through the mount table, and `/proc/mounts` still
carries the string captured at mount time. **A live `vgrename` renames the
device-mapper nodes but not the recorded mount source**, so the old name is
unresolvable and the new one is not what the kernel was told. It cannot become
correct until after a reboot — so `update-grub` **cannot succeed before one**.

**Fix. Hand-edit `grub.cfg` to reach a bootable state, reboot, then regenerate.**

```bash
ls -la /dev/mapper/                        # expect vg--root-*, no ubuntu--vg-*
sudo grep -n 'root=' /boot/grub/grub.cfg   # mode 600 -- sudo needed

# only if root= still names the old device:
sudo cp /boot/grub/grub.cfg /boot/grub/grub.cfg.bak
sudo sed -i 's/ubuntu--vg-ubuntu--lv/vg--root-ubuntu--lv/g' /boot/grub/grub.cfg
sudo reboot

# AFTER the reboot, regenerate properly -- both now succeed
sudo update-grub2 && sudo update-initramfs -u -k all
```

Hand-editing a generated file is legitimate here: it is a one-off to reach a
bootable state, and `update-grub` regenerates it cleanly afterwards. With
nothing persisted, the alternative is to press `e` at the GRUB menu, correct
`root=` on the `linux` line, and `Ctrl-X`.

**`update-grub` failing is not itself destructive** — it writes to a temp file
and renames, so the previous `grub.cfg` stays intact. But it still names the old
device, and **the machine drops to an initramfs shell if rebooted as-is.**

**Let `update-initramfs` finish.** It was interrupted with `^C` on the first
attempt, which is worse than not running it: root lives on this VG, so an
initramfs that half-describes it does not boot.

**Two things that made this survivable, worth checking on any host:**
`set root='lvmid/<vg-uuid>/<lv-uuid>'` locates `/boot` by **UUID**, and
`/etc/fstab` uses `dm-uuid-LVM-<uuid>`. Both encode UUIDs, not names, and
survive the rename. Only the `root=` kernel argument uses the mapper name.

### A thin pool that will not activate at boot, long after it was created fine

**Symptom.** `lvcreate` succeeded; the pool refuses to come up on the next boot.

**Cause.** `thin-provisioning-tools` is missing. It provides `thin_check`, and
**LVM refuses to activate a thin pool without it.**

**Fix.** Install it when creating the pool, not when the failure appears — the
gap between the two is a reboot, which is what makes this hard to attribute.

### `thin_pool_autoextend_*` is configured and the pool still filled up

**Symptom.** Autoextend thresholds are set and the pool never grows.

**Cause.** Two independent ways to have a decorative guardrail:

- **`lvm2-monitor.service` is not running.** The `thin_pool_autoextend_*`
  settings are read by `dmeventd`; without the monitor they are inert
  configuration. This is the single most likely way to believe there is a
  guardrail when there is none.
- **The pool owns the whole VG.** Autoextend can only grow into free VG space.
  `-l 100%FREE` leaves it nowhere to go.

**Fix.** `systemctl is-active lvm2-monitor`, and create the pool at `-l 90%FREE`
so ~150 G stays unallocated **deliberately**.

**This is not hypothetical — it is the state of the machine that was replaced.**
`pve-data` took 1.7 T of a 1.82 T VG, leaving 16 G, and that is precisely why
shrinking it was impossible when the migration needed the space. Do not rebuild
the same trap.

### `xl create` fails on a missing block device after `lvcreate -s`

**Symptom.** The snapshot exists in `lvs` and `/dev/vg-root/<clone>` does not.
`lvs -o lv_attr` shows `Vwi---tz-k` — trailing **`k`**, positions 5–6 `--`:
inactive, not open, no `/dev` node.

**Cause.** `lvcreate -s` on a **thin** LV sets the activation-skip flag, so the
new volume is not activated. **Thick snapshots do not behave this way**, so this
does not surface until the first clone on new thin storage.

**Fix.** Either clear the flag at creation or override it at activation:

```bash
lvcreate -s -kn -n ubuntu-1-clone vg-root/ubuntu     # clear at creation
lvchange -ay -K vg-root/ubuntu-1-clone               # or override at activation
```

`sandboxd/clone.py::argv_lvcreate` uses `-kn`, on top of dropping `-L`.

### `grep /boot/grub/grub.cfg` says Permission denied

**Symptom.** A plain `grep` on `grub.cfg` fails even though the file exists.

**Cause.** `grub.cfg` is mode 0600. Nothing to do with the content.

**Fix.** `sudo`. Worth knowing because it appears mid-sequence in a chain of
real errors and reads like another symptom of the same fault.

### `update-grub2` exits 0 and `grub.cfg` does not change

**Symptom.** `update-grub2` (or `update-grub`, the same `grub-mkconfig -o
/boot/grub/grub.cfg`) returns 0, and `grub.cfg` keeps its old timestamp and
its old Xen boot line. Run as `grub-mkconfig` to stdout, it prints only:

```
Sourcing file `/etc/default/grub'
Sourcing file `/etc/default/grub.d/xen.cfg'
```

and no menu entry at all — observed 2026-10-20, four lines in total.

**Cause.** `/etc/default/grub.d/xen.cfg` from the drakvuf-builds
`xen-hypervisor` package checks for `drak-find-xen-defaults` and runs `exit 0`
when it is missing. The file is *sourced*, so that `exit` ends `grub-mkconfig`
before it writes anything, with status 0. Removing `xen-hypervisor` to install a
Xen built from source removed `drak-find-xen-defaults` and kept `xen.cfg`, a
conffile, which is exactly this state.

**Fix.** Drop the check from `xen.cfg` — the operator commented it out on
2026-10-21 — or install `automation/xen-grub.cfg` there, which `make xen` does.
**Do not purge `xen-hypervisor` instead**: that deletes `xen.cfg`, and with it
the line that makes GRUB boot Xen by default, so the next boot comes up as plain
Ubuntu. Afterwards `sudo grep -c multiboot2 /boot/grub/grub.cfg` should be
non-zero and the timestamp current.

**Why it went unnoticed.** The old `grub.cfg` kept booting the new Xen, because
its entries load `/xen.gz` and the new package replaced that file. Only a
change to the boot line would have shown it.

### `git apply` of the altp2m fix: `patch failed: xen/arch/x86/mm/altp2m.c:220`

**Symptom.** The patch posted to xen-devel does not apply to the `xen`
submodule at `RELEASE-4.20.1`.

**Cause.** It was written against Xen's development branch, where
`p2m_switch_vcpu_altp2m_by_id()` checks `idx >= d->nr_altp2m`; 4.20.1 checks
`idx >= MAX_ALTP2M`. The change itself is identical.

**Fix.** Apply `automation/xen-altp2m-pause-vcpu.patch`, the 4.20.1 backport,
which is what `make xen` does.

### `~/drakvuf` did not exist, but the build continued anyway

**Symptom.**

```
bash: cd: /root/drakvuf: No such file or directory
Directory already configured.
```

**Cause.** Two things at once. The DRAKVUF checkout is at
`/home/user/drakvuf`, not `/root/drakvuf`, and `~` resolves differently under
`sudo`/`root` than for the operator. **The `cd` failed and the following
commands ran in the wrong directory** — chained with `;` or newlines rather than
`&&`, so nothing stopped.

**Fix.** Use absolute paths for the DRAKVUF tree, and chain with `&&` when a
later step is meaningless without an earlier one. The same session shows
`grep -rn … /root/drakvuf/src/` returning "No such file or directory" for the
same reason.

---

# Dom0, Xen and the guests

### Every `DRAKVUF_*` chain vanished and clones are running unfiltered

**Symptom.** `iptables -S DRAKVUF_ISOLATION` reports no such chain, on a host
where it existed minutes ago. Clones that were mid-analysis keep running, with
no inter-clone isolation, no LAN block and no Dom0 protection. Nothing logged
an error for them: they complete and look normal. Every job that starts after it
fails with `Dom0's firewall does not isolate a clone now` and the rule that is
missing (since 2026-12-29; before that they ran like the others).

**Cause. FakeNet-NG was started with its default `LinuxFlushIptables: Yes`.**
That option "flush[es] all `iptables` rules before adding rules for
FakeNet-NG" (its README), which on this host means the entire containment
posture, for every clone currently running, while they run.

Its README promises "the Linux Diverter will restore the old rules as long as
its termination sequence is not interrupted". **That conditional is the whole
trap.** A `kill -9`, an OOM kill, a crash, or a host reset means they are never
restored, and Dom0 comes back with malware VMs on an unfiltered network.

**Fix.** `LinuxFlushIptables: No` in `automation/fakenet.ini`, which is how the
reference config ships. `sandboxd/tests/test_egress.py` asserts it, so this
cannot regress silently. Then restart `sandboxd`, which ends every clone and
installs the chains again, and treat any clone that was running as contaminated —
it had unrestricted network access for an unknown interval. If the message comes
back with FakeNet configured as shipped, something else on Dom0 empties the
firewall: `nft monitor` shows it at work.

**The related setting, same file, different failure.** `DivertTraffic: Yes`
(also FakeNet's default) makes its diverter install a **blanket** `REDIRECT` in
`PREROUTING`, capturing every analysis VLAN rather than the ones running in
`simulated`. A clone submitted as `offline` would then be answered by the fake
Internet — `offline` silently stops meaning offline, and the report shows a
sample talking happily to something it was never supposed to reach. There is no
error to see; it looks exactly like a result. Ships as `No`, also asserted.

### A clone in `tor` or `simulated` reports that nothing would connect

**Symptom.** The analysis completes. The pcap shows the clone sending SYNs, or
DNS queries, and getting nothing back or an instant RST. The report reads as a
sample whose infrastructure is down.

**Cause.** The redirect rules were installed but **nothing is listening on the
port they point at** — tor not started, FakeNet not running, or either bound
somewhere other than expected. A `REDIRECT` to a closed port is refused
immediately, which looks identical to a dead C2.

**This should not reach you**, and if it did, say so: `sandboxd` probes the
listener before offering the mode at all, and probes it again at launch,
falling back to `offline` and recording the reason in `egress_applied`. Check
the report — a run that fell back says so:

```
requested: simulated   applied: offline
reason: simulated responder not listening on 127.0.0.1:38926 at launch
```

If the report shows `applied: simulated` and the traffic still went nowhere,
the listener was up but not answering, which is a FakeNet or tor problem rather
than a firewall one. `journalctl -u drakvuf-tor@<vlan>` and `journalctl -u
fakenet` are the next stop, not `iptables -S`.

**If the pcap has no SYN and no DNS query at all** — only `BOOTP/DHCP, Request`
from `0.0.0.0` — the clone never had an address, and neither tor nor the rules
are involved. The next two entries. If the pcap is silent even though the
guest has its address, see "An Ubuntu clone has its address but nothing
leaves". If connections are accepted but stay empty for the first minutes,
see "A `tor` clone's first connections hang for about two minutes".

### A Windows clone has no network in any egress mode

**Symptom.** Every Windows job reads as a sample that never talked, whatever
its egress mode. The pcap holds a RARP at restore and then only
`BOOTP/DHCP, Request from <mac>` from `0.0.0.0.68` and `dhcp6 solicit` — never a
packet from `172.16.<vlan>.2`. The `tor` redirect counters stay at 0. Inside
the clone `ipconfig` shows `Autoconfiguration IPv4 Address . . : 169.254.…`
and no gateway. Yet preconfig succeeded, and the network step's `injector`
printed `STATUS:SUCCESS`.

**Cause.** `netsh interface ip set address` needs an administrator token, and
until 2026-11-11 the network step ran from the sample's anchor, `explorer.exe`.
The analysis user is in Administrators, but UAC filters that group out of
explorer's token: `whoami /groups` from it reads
`Mandatory Label\Medium Mandatory Level`. `netsh` printed

```
The requested operation requires elevation (Run as administrator).
```

and exited 1. `shellexec` returns when the process starts, so Dom0 never saw
it. Diagnosed on clones of the state saved 2026-11-04, by reading the output
back with `injector -m readfile`.

**Fix.** The network step runs `cmd.exe /c netsh …` with `createproc` from
`services.exe`, which is SYSTEM, at the PID in
`SANDBOXD_INJECTION_PID_WINDOWS_NETCFG` (`make setup_hooks_windows` records it
beside the explorer.exe one). The sample still starts from explorer.exe.
Ten clones in a row on 2026-11-11: 10/10 took their address and fetched
`https://example.com` through `tor`, with `createproc` taking 19.0 s each time.
**Not `winlogon.exe`**: it never scheduled the hijacked thread, and `injector`
timed out at 60 s. `sandboxd/stages.py` `Config.netcfg_pids` has the rest of
the measurement. In production on the state saved 2026-11-12 (services.exe
772): job `47fdf99f` took `172.16.1.2` and reached the internet through `tor`,
after the wait in "A `tor` clone's first connections hang for about two
minutes".

### An Ubuntu clone's address vanishes seconds after restore

**Symptom.** From the same saved state, some Ubuntu jobs reach the network and
some reach nothing. In the pcap of one that reached nothing, `172.16.<vlan>.2`
appears once — an IGMP report about 3 s after restore — at the same moment the
clone starts sending `BOOTP/DHCP, Request` from `0.0.0.0`, and never again.
`ip -br addr` in the clone 20 s later shows `eth0` with no IPv4 address.

**Cause.** The template runs `systemd-networkd` on `eth0` with `dhcp4: true`,
from `/etc/netplan/50-cloud-init.yaml`. cloud-init rendered that file at first
boot from the installer's network config,
`/etc/cloud/cloud.cfg.d/90-installer-network.cfg`. On restore the guest journal
shows `eth0: Lost carrier` then `Gained carrier`, and networkd restarts DHCP on
the link. sandboxd's `ip addr add` lands in that window, and whether the
address survives depends on the order: on 2026-11-11 one clone kept it and
another lost it. NetworkManager is not involved: it lists `eth0` as
`unmanaged` (`10-globally-managed-devices.conf`). **That networkd is what
removes the address is inferred** from the pcap and the journal. At its
default log level networkd does not log removing an address it did not
configure.

**Fix.** DHCP stays on for the install itself, which downloads packages over
`xenbr0`, and `make ubuntu_analysis_vm` switches it off in its last two
late-commands. The first version disabled cloud-init's network configuration
and removed the netplan files. The image built that way and saved 2026-11-12
sent no DHCP at all (job `df81d898`), but it had a different failure: no
`eth0`. See the next entry. The late-commands now have cloud-init render a
netplan file with `eth0` under networkd and `dhcp4: false`, so networkd brings
the link up and runs no DHCP client. **Unproven until an image is built that
way**, including whether networkd leaves sandboxd's address and route alone
across the carrier loss and gain of a restore.

### An Ubuntu clone has its address but nothing leaves

**Symptom.** In the clone, `curl google.com` and `ping 1.1.1.1` fail, and the
pcap shows nothing from them — no DNS query, no SYN, no ICMP. The pcap may be
empty until someone runs `ip link set eth0 up` in the guest, and then holds
only mDNS and MLD from `172.16.<vlan>.2`. Even after that, nothing leaves.
`ip a` shows the address on `eth0`; `ip route` has no default route, and
`/etc/resolv.conf` still points at `127.0.0.53`.

**Cause.** `eth0` was administratively DOWN in the saved state: the
2026-11-12 image had no netplan file, so nothing brought the link up at boot.
sandboxd's network step ran `ip addr add`, which works on a down link, then
`ip route replace default via 172.16.<vlan>.1`, which is refused there because
the gateway is on no connected route. The `&&` chain stopped, so neither the
default route nor `nameserver 1.1.1.1` was ever set. `execproc` returns at
process start, so Dom0 saw a successful injection. Diagnosed 2026-11-12 from
job `df81d898`: its trace records the console commands above, and the pcap's
first packet is the MLD report the link sent when it was brought up by hand.

**Fix.** sandboxd's Ubuntu network step now starts with
`sudo ip link set eth0 up`, which does nothing when the link is already up,
so the 2026-11-12 image works without a rebuild. The next image brings the
link up itself (previous entry). With the link up, the next failure was name
resolution: next entry.

### An Ubuntu clone reaches addresses but resolves no names

**Symptom.** In the clone, `wget 1.1.1.1` works through `tor`, but
`curl google.com` prints `curl: (6) Could not resolve host`, and the pcap has
no DNS query at all, to any server. `ip a` and `ip route` look right:
`172.16.<vlan>.2/24` on `eth0` and a default route via `172.16.<vlan>.1`.
`ping 1.1.1.1` and `ping 172.16.<other vlan>.1` getting no reply is expected in
`tor`, which carries TCP only, and is not this.

**Cause.** `/etc/resolv.conf` on Ubuntu is a symlink to systemd-resolved's
`/run/systemd/resolve/stub-resolv.conf`. sandboxd wrote `nameserver 1.1.1.1`
through it, and resolved rewrote the file whenever a link changed state. The
trace of job `df81d898` (2026-11-12) has three rewrites within 2 s of `eth0`
coming up. Since sandboxd brings the link up itself, one lands just after its
write. The file reads `nameserver 127.0.0.53` again, and resolved has no
upstream server: nothing manages `eth0`, so nothing gave it one. Every lookup
fails inside the guest, so no packet ever leaves. Seen on job `97ba17a5`,
whose trace was deleted after upload, so the mechanism rests on `df81d898`.

**Fix.** The network step now runs `sudo rm -f /etc/resolv.conf` before
writing it, so it becomes a plain file that resolved never touches. glibc
reads it directly, and Ubuntu's `hosts:` line uses `dns`, not `resolve`. The
query goes to `1.1.1.1:53` and the `tor` rules redirect it to tor's
`DNSPort`. **Not yet run on a clone.**

### A `tor` clone's first connections hang for about two minutes

**Symptom.** A clone in `tor` resolves names, and every SYN gets a SYN-ACK
within microseconds, but no data comes back for the first minute or two. Then
it starts working. The tor's journal (`journalctl -u drakvuf-tor@<vlan>`,
`tor@default` until 2026-12-25) has:

```
Tried for 120 seconds to get a connection to [scrubbed]:443. Giving up. (waiting for circuit)
```

Under Windows the guest reports no internet, and anything the sample tries
early fails.

**Cause.** The SYN-ACK is tor's own `TransPort` on Dom0 accepting the
redirected connection, so it says nothing about the internet. tor then needs a
circuit for the stream, and an idle tor stops keeping one ready ("Tor has been
idle for 3600 seconds; assuming established circuits no longer work"). On
2026-11-12, tor had been restarted 2.5 h earlier with no traffic since. Job
`47fdf99f`'s first streams waited from 14:47:15, one gave up after 120 s, and
data came back from 14:49:31.

**Fix — Candidate.** `automation/torrc` sets `CircuitsAvailableTimeout 24 hours`
so that an unused circuit is kept open between analyses. `tor --verify-config`
accepts it (Dom0, 2026-11-12). Since 2026-12-25 every VLAN has a tor of its own
that nobody uses between its jobs, so `sandboxd` restarts one that is older than
half an hour when a job asks for it (`REFRESH_AFTER` in `sandboxd/tor.py`),
before the guest's network is configured. How long tor had is in its log:
`vlan <n>: its tor goes to a job <seconds> s after its restart`. Since then
each tor also gets one lookup as it starts, which makes it build a circuit, and
never goes dormant. **Unmeasured**: whether any of this removes the wait.

### tor dies with signal 11, or logs `Possible loop in your NAT rules?`

**Symptom.** The tor's journal (`journalctl -u 'drakvuf-tor@*'`, `tor@default`
until 2026-12-25) has the first line, and often the others right after it:

```
Rejecting request for anonymous connection to private address [scrubbed] on a TransPort or NATDPort.  Possible loop in your NAT rules?
Tor 0.4.9.11 died: Caught signal 11
tor@default.service: Main process exited, code=dumped, status=6/ABRT
```

**Not a NAT loop.** The first line is tor refusing a connection to a private
address. It is harmless by itself.

**Cause of the crash.** A fault in tor. It makes its list of waiting streams
(`pending_entry_connections`) with the first stream it takes. When a stream that
it *refuses* comes before that, closing it reads the list that does not exist
yet (`connection_ap_about_to_close`, `connection_edge.c:1125`). 0.4.9.18 has the
same code. Refused are connections to a private address, and to an address in
`10.192.0.0/10` that no `.onion` lookup made.

Two things did that here. `sandboxd`'s own check whether tor was up connected
from `127.0.0.1`, which is private. And a sample can: its connections go to tor
whatever their address. A tor that is dormant, or was when it was stopped, stays
in this state until its first real stream: on Dom0 for days. Its journal has 17
such ends between 2026-11-02 and 12-22, each after the first line above.
systemd started tor again each time, and the jobs' other connections were lost.

**Fix (2026-12-25).** The check reads the kernel's list of sockets and connects
to nothing (`egress.listener_ready`). `drakvuf-tor@.service` sends each new tor
one ordinary lookup before a clone can reach it (`ExecStartPost`), and
`automation/torrc` keeps tor from going dormant. In a VM, tor 0.4.9.11, 15
connections of each kind, each to a tor that had just started:

| Connection | ended tor before | after |
|---|---|---|
| from Dom0 itself, closed at once or held (the old check) | 30 of 30 | 0 of 30 |
| from the clone to a private address or its gateway | 45 of 45 | 0 of 45 |
| from the clone to a `.onion` address nobody looked up | 15 of 15 | 0 of 15 |
| from the clone to a public address | 0 of 30 | 0 of 30 |

If it comes back, look whether the unit still has its `ExecStartPost`. What is
left is the moment between tor's start and that lookup, which a clone can only
meet when its own tor ended during the job and was started again.

### `sandboxd` does not offer `tor`, or a job that asked for it ran `offline`

**Symptom.** One of these in `sandboxd`'s log, and on the job's page
`applied: offline` with "an earlier job's addresses may still be in the tor of
VLAN 1, which could not be restarted at launch":

```
vlan 1: its tor (drakvuf-tor@1.service) could not be restarted: Failed to restart drakvuf-tor@1.service: Unit drakvuf-tor@1.service not found.
exit 'tor-default' (tor) is configured but no analysis VLAN has a working tor of its own (…) -- NOT offering it.
```

**Cause.** Since 2026-12-25 each VLAN has a tor of its own, which is restarted
after every job that used it. A VLAN whose tor could not be restarted gets none:
the old process may still hold the names the last job looked up. That
`tor.service` runs and 9040 answers does not help; nothing uses that one.

**Fix.** `Unit … not found`: run `make sandboxd`, which installs the unit, and
start the daemon again. Anything else: `journalctl -u drakvuf-tor@1`. A port that
is taken and an option tor does not know both end it at the start. The next job
on that VLAN that asks for `tor` tries the restart again, so a cause that is gone
needs nothing more. An exit that was not offered at the daemon's start is
offered again only by the next start.

### A clone drops to an initramfs shell with `UNEXPECTED INCONSISTENCY`

**Symptom.**

```
/dev/xvda5: recovering journal
/dev/xvda5 contains a file system with errors, check forced.
Inode 2622029 has an invalid extent node (blk 10518898, lblk 0)
```

Everything else looks right: `root=UUID=…` matches, the device is present,
`blkid` in the initramfs reports the correct UUID and type.

**Cause.** A `.bak` memory image was restored against a **disk it was not saved
from**. The guest's kernel carried in-memory filesystem state — inode cache,
journal position, block allocation — describing a different disk, wrote against
this one, and was `xl destroy`'d without a clean shutdown, repeatedly. The
golden was *not* at fault; `e2fsck` on the origin came back clean.

**Fix. Never restore a `.bak` against a disk it was not saved from.** The
pairing is not advisory. Rebuild the template so image and disk match.

**What this invalidates, and it is the part worth remembering:** every check
that passed beforehand was **memory-only**. `xl restore` resumes RAM;
`vmi-process-list` reads RAM. Neither touches the root filesystem, so a broken
disk stays invisible until `xl create`. Any throughput figure measured against
such a guest describes a degraded guest — the 902 events/sec taken here was
discarded.

**Do not over-attribute to it.** This finding originally also blamed the
corruption for an anomalously low clone CPU figure (1.0%). **Refuted by
measurement**: a rebuilt template on a verified-clean golden, with a matched
memory image, produces the same ~0.8%. The corruption was real and worth fixing
and was not the cause of that number — a reminder that one confirmed fault
happily absorbs blame for unrelated symptoms.

*Source: `docs/runbooks/12-baremetal-trial.md` FINDING D-1.*

### A template's disk drifted away from its saved memory image

**Symptom.** Clones from a template start failing the way FINDING D-1 describes
— `UNEXPECTED INCONSISTENCY` on the root filesystem — some time after a manual
operation on that template.

**Cause.** `misc/*_sandbox.cfg` points at the **template LV, writable**
(`phy:/dev/vg-root/ubuntu_sandbox,hda,`**`w`**). Restoring against that config
and then `xl destroy` **advances the disk while the `.bak` stays where it was**.
That is exactly how D-1's corruption was produced.

**Fix.** Use `misc/*_sandbox.cfg` **only for edits that end in `xl save`**, which
is what re-pairs disk and memory. `sandboxd/clone.py::rewrite_config` never
touches it — it rewrites the `disk=` line to point at the per-clone snapshot,
and anything manual should do the same.

| Operation | Config | Ends in |
|---|---|---|
| Editing the template (anchor swap, network flush) | `misc/*_sandbox.cfg` | **`xl save`** — mandatory |
| Validating a restore | temp cfg on a throwaway snapshot | `xl destroy` + `lvremove` |
| **Measuring** | temp cfg on a throwaway snapshot | `xl destroy` + `lvremove` |

Measuring on a throwaway is also more correct: every run starts from a
byte-identical disk instead of inheriting the previous run's writes.

To check whether a template has already drifted, compare `Data%` against its
value immediately after the last `xl save`:

```bash
sudo lvs -o +data_percent vg-root/ubuntu_sandbox
```

### The console says `Guest has not initialized the display (yet)`, and the job is `completed`

**Symptom.** Every screenshot of an Ubuntu or ordinary Windows job, and its live
console, is that one line on black, 640x480. `capture.pcap` is 24 bytes, a
header and no packet. The job runs its full time and ends `completed`. Jobs with
the display card are fine. Since the check described below, the job fails
instead: `… is not the config ubuntu_sandbox.bak was saved with: …`.

**Cause.** The template is not the one the saved state was made with. It is in
`state/xen-vms/`, or in `misc/xen-vms/` on a Dom0 set up before 2026-12-31. There,
`make` wrote it over a plain version that git tracks, and `git checkout .`,
`git stash` or `git reset --hard` puts the plain one back. In `state/xen-vms/`, a
`make setup_hooks_*` after the save, with another size say, does the same.
The first happened on 2026-12-23 at 19:45, to clear local changes that were in
the way of a pull. `windows_gpu_sandbox.cfg` is ignored by git and survived.

One setting of it is enough. Four throwaway clones of the same saved state, 25 s
after the restore:

| Config | Display |
|---|---|
| git's | 640x480, the placeholder |
| the host's | 1680x1050, the desktop |
| the host's without `xen_platform_pci = 0` | 640x480, the placeholder |
| git's plus `xen_platform_pci = 0` | 1680x1050, the desktop |

The likely reason, not traced: the setting decides whether QEMU has one more PCI
device, and the saved devices then do not land where they were. `xl restore`
exits 0 and QEMU's log is the same line for line, so neither says so.

**Fix.** Put the host's file back. There is a copy beside each saved state:

```bash
# DOM0
cd /root/drakvuf-multios-sandbox && cp state/ubuntu_sandbox.cfg state/windows_sandbox.cfg state/xen-vms/
```

A running clone has its own copy of the config and is not affected. Without
that copy, Ubuntu's is git's file with these changes:

```bash
# DOM0
cfg=state/xen-vms/ubuntu_sandbox.cfg
mac=$(python3 scripts/xen-identity.py mac ubuntu)
git show HEAD:misc/xen-vms/ubuntu_sandbox.cfg | sed "s/^viridian = 0/viridian = 1/; s/^shadow_memory = 32/shadow_memory = 128/; s/model=e1000,/model=e1000,mac=$mac,/" > $cfg
python3 scripts/xen-identity.py xl-cfg state/firmware >> $cfg
```

For Windows, read what the state was saved with, the JSON at the start of the
file: `head -c 8000 state/windows_sandbox.bak | strings`.

**Run the affected jobs again.** They have no network traffic, so what the
sample does after reaching a server is missing from them.

`sandboxd/clone.py::template_differences` compares the two before each clone and
refuses the job when they differ, naming every setting.

### `preconfig-*.sh` does not build a template — it runs at analysis time

**Symptom.** Following "copy golden → apply preconfig → boot → save state" and
getting a template with no injection anchor.

**Cause.** The preconfig stage runs at **analysis** time against a **clone**,
and does two things: stages the sample with `injector -m writefile`, then sets
that clone's VLAN address with `injector -m execproc`. **It never touches the
template.** (Was `preconfig-<os>.sh`; now `sandboxd/stages.py`'s preconfig
phase, with the argv in `sandboxd/guests.py`. The trap is unchanged.)

**Fix.** What actually makes a template is booting the disk, **starting an
injection anchor**, and `xl save`. The anchor is the whole point — see the
anchor entries under *Guest execution and samples*.

### `xl vcpu-list 0` shows one vCPU with a multi-CPU affinity mask

**Symptom.** Five of Dom0's six vCPUs are pinned 1:1; the sixth keeps the
default mask `0,2,4,6,8,10` and floats. It was observed on pCPU 6 — another
vCPU's pinned core — while pCPU 10 sat unclaimed.

**Cause.** `dom0_vcpus_pin` against a **sparse** online pCPU set. Nested, QEMU
presented 12 flat vCPUs so Xen's pCPUs were contiguous `0–11` and all six pinned
cleanly. On bare metal `smt=0` parks the odd siblings and the sixth pin does not
take. **This is bare-metal-only** — it cannot be reproduced in the old lab.

**Fix.** `xl vcpu-pin 0 5 10`, which does **not** survive reboot; or drop
`dom0_max_vcpus` to 5 so the boot line and reality agree. A floating vCPU can
share a physical core with a pinned one, which is invisible contention.

Not seen with `dom0_max_vcpus=8` on Xen 4.22.1 (2027-01-01): all eight took their
pin.

*Source: `docs/runbooks/12-baremetal-trial.md` FINDING C-1.*

### `cpus = "6-11"` in a guest config gave the clone Dom0's cores

**Symptom.** A clone configured onto what looks like six dedicated CPUs gets
three, all of them shared with Dom0.

**Cause.** Under `smt=0` Xen parks the odd siblings, so `6-11` resolves to
`{6,8,10}` — every one of them inside Dom0's `0,2,4,6,8,10` partition. The range
notation is evaluated against *online* pCPUs, and the online set is not
contiguous.

**Fix. Enumerate P-cores explicitly; ranges are safe only across `16-31`**,
where no sibling is parked. As of 2026-08-31 the partition is Dom0 on all eight
P-cores and guests on E-cores, and it is **generated** — `CLONE_PCPUS` and
`PLATFORM_PCPUS` in `automation/platform.env` are the source, and
`scripts/gen-xen-configs.py` writes them into `misc/*.cfg`. Editing a `cpus =`
line by hand is reverted on the next run.

**Verify the boot line separately.** `dom0_vcpus_pin` hands Dom0 the first N
*online* pCPUs, and nothing in this repository can enforce what
`/etc/default/grub.d/` says. Check with `xl vcpu-list 0` after any change — see
the floating-vCPU entry above.

### A headless box never came back after bridging its NIC

**Symptom.** `netplan apply` on the interface carrying your SSH session, and the
machine is gone.

**Cause.** Two, and the second is the quiet one:

- Bridging the NIC that carries your own session is the riskiest single step in
  the bare-metal build. There is no second path in.
- **With DHCP, the bridge takes a new MAC** unless `macaddress:` pins it to the
  NIC's. The lease changes and the box reconnects at an address nobody is
  watching.

**Fix.** Use **`netplan try`**, which reverts automatically after 120 s unless
confirmed — never `netplan apply` — and give the bridge a **static** address.
Dom0 is `192.168.1.6/24` static for exactly this reason.

**One thing to re-check afterwards:** `sandboxd` dials *out*, so Dom0's own
address appears in no config — but if the mTLS client certificate
`dom0-lab.crt` carries an IP SAN, it now names the wrong address.

### The Xen boot line changed without anyone editing it

**Symptom.** `dom0_mem`, `dom0_max_vcpus` or `smt` differ from what
`/etc/default/grub.d/` says.

**Cause.** `drakvuf-bundle` can rewrite the Xen command line on any
`update-grub`: its `xen.cfg` sources `drak-find-xen-defaults`, which computes
Dom0's resources. Only while the bundle is installed — removed, the same file
stops `update-grub` from writing anything, see
[`update-grub2` exits 0 and `grub.cfg` does not change](#update-grub2-exits-0-and-grubcfg-does-not-change).

**Fix.** Re-read the live boot line after **any** package operation that could
trigger `update-grub`, not just after editing grub config. `CURRENT-STATE.md`
§1.2 carries this as a standing WATCH.

### Dom0 stops responding while DRAKVUF runs with `--parallel-events`

**Symptom.** Dom0 hangs mid-trace: its vCPUs spin inside Xen and stop
handling interrupts, so SSH, the console and the trace all stop together. Seen
on a Linux HVM guest while a VNC client was connected to it.

**Cause.** A deadlock in Xen 4.20.1's altp2m code. A vm_event response that
switches a vCPU's altp2m view (`VM_EVENT_FLAG_ALTERNATE_P2M`, which DRAKVUF
sends constantly) waits for that vCPU to be descheduled while holding the
altp2m list lock. The vCPU needs the p2m lock to get off its pCPU, and a
log-dirty write fault on a third vCPU holds the p2m lock while it waits for the
altp2m list lock. QEMU tracking dirty VRAM for the VNC client is what produces
the log-dirty faults. Parallel event processing answers far more responses
while other vCPUs run, which is why it shows up there.

**Fix.** Xen with the fix, `automation/xen-altp2m-pause-vcpu.patch` —
installed on Dom0 2026-10-19, procedure `make xen`. The fix is
[posted to xen-devel](https://lists.xenproject.org/archives/html/xen-devel/2026-10/msg01125.html).

### `make xen` — `pod2man`: `Can't open Entering: No such file or directory`

**Symptom.** `make xen` builds the hypervisor and the tools, then stops in
`docs/` with one `Can't open Entering` per man page and
`[Makefile:176: man5/xl.cfg.5] Error 2`. The command above them reads
`pod2man --release=make[2]: Entering directory '.../docs' 4.20.1 make[2]: Leaving directory '.../xen'`.

**Cause.** Xen's build ran as a sub-make of the repository's Makefile and
inherited its `MAKEFLAGS`/`MAKELEVEL`. `docs/Makefile` takes the version from
a nested `make xenversion`, and with those set GNU make 4.3 printed its
directory lines into that output despite `--no-print-directory`. The same
commands from a shell, as the 2026-10-19 install was done, are unaffected;
reproduced on Dom0 2026-11-01 with `make -n install-docs` both ways.

**Fix.** The `xen` recipe unsets `MAKEFLAGS MFLAGS MAKELEVEL` before it
builds. With an older checkout, `make --no-print-directory xen` does the same.

### `make xen` after a moved pin — `Your local changes … would be overwritten by checkout`

**Symptom.** The pin of `drakvuf/xen` names another release, and `make xen`
stops before it builds anything, on the plain kernel and with the platform
down:

```
error: Your local changes to the following files would be overwritten by checkout:
	xen/arch/x86/hvm/vmx/vmx.c
```

Or it runs through, and `/boot` has the older release's `xen-<version>.gz` beside
the new one. Found in the development container on 2026-12-31, before the pin
moved to 4.22.1; it was not seen on Dom0.

**Cause.** `make xen` leaves our patches in the tree, and git does not check
another commit out over a file they changed. The recipe dropped them only after
the update. The second: Xen's `make install` adds to `dist/install` and never
empties it, `debball` packs all of it, and `apt install ./dist/xen*.deb` also
matched the older package.

**Fix.** Since 2026-12-31 the recipe drops the changes before the update, empties
`dist/install` and installs the package it has just built, by name
(`sandboxd/tests/test_makefile_xen.py`). With an older checkout, before
`make xen`: `git -C drakvuf/xen checkout -- .`, and move `drakvuf/xen/dist` away.

### `make xen` — `__builtin_strncpy output truncated` in `tools/libacpi/build.c`

**Symptom.** `-Werror=stringop-truncation` at `fixed_strcpy(...oem_id,
ACPI_OEM_ID)`, from libxl's build of `tools/libacpi/build.c`.

**Cause.** `scripts/xen-identity.py` gives the ACPI tables a real vendor's OEM
ID, which fills its 6-byte field (Xen's is `"Xen"`), and the macro copied it
with `strncpy()`. The field needs no NUL; GCC 13 calls it a truncation.

**Fix.** `automation/xen-guest-identity.patch` copies the IDs as fixed-width
fields. Compile-checked on Dom0 with the flags `make -n` gives for libxl's and
hvmloader's builds of `build.c`.

### `make xen` — `internal compiler error: Segmentation fault`, or the assembler's `Internal error`

**Symptom.** A full `make xen` crashes in the toolchain itself, a different
file each time: `cc1` in `xen/common/unlzma.c` (`during RTL pass: ira`), then
`as` in an OVMF module (`/tmp/cc*.s: Internal error (Segmentation fault)`).
No OOM kill, no machine check in the kernel log.

**Cause, suspected, not confirmed.** Dom0's CPU is an i9-13900KF, the
generation whose cores degrade under old microcode and then fail under
all-core load; this BIOS still carries microcode `0x10f` (Ubuntu loads `0x133`
at boot). The 125 search builds before were incremental and never crashed;
`make xen` rebuilds everything on 32 threads.

**Workaround.** Build on the E-cores only, `taskset -c 16-31 make xen`
(`nproc` follows the mask). The lasting fix is a current BIOS, and the chip
checked under full load after it.

### Uncommenting `XEN_OVERRIDE_GRUB_DEFAULT=0` still boots Xen

**Symptom.** To boot Dom0 without Xen, the one boot Xen may be built on,
`XEN_OVERRIDE_GRUB_DEFAULT=0` is uncommented in
`/etc/default/grub.d/xen.cfg` and `update-grub2` run; the reboot comes back on
Xen. The RDTSC and al-khaser searches stop with `dom0 booted, but not into
native` (2026-11-01, the first boot after `make xen`).

**Cause.** `automation/xen-grub.cfg` set `GRUB_DEFAULT` to the Xen entry
unconditionally and had no `XEN_OVERRIDE_GRUB_DEFAULT` line at all. Nothing in
`/etc/grub.d` reads that variable: only a `xen.cfg` that tests it before
setting `GRUB_DEFAULT` makes it a switch, which the file `make xen` replaced did.

**Fix.** The file sets `GRUB_DEFAULT` only while the commented
`#XEN_OVERRIDE_GRUB_DEFAULT=0` stays commented; uncommented, GRUB boots entry 0
of `/etc/default/grub`, Ubuntu without Xen. Checked on Dom0 with
`grub-mkconfig -o` both ways.

### Dom0 comes back on the plain kernel after an evasion search

**Symptom.** After `rdtsc_search.sh` or `alkhaser_search.sh` stopped — an
error, Ctrl-C, the search machine down — Dom0 boots Ubuntu without Xen: no
`control_d` in `/proc/xen/capabilities`, `xl` fails. Or the next search
refuses to start with `A previous search did not put dom0 back`.

**Cause.** Since 2026-11-04 the searches make the plain kernel the GRUB
default while they run and boot each variant's Xen once with `grub-reboot`,
so that a variant that panics at boot, or a search that dies, leaves Dom0
reachable instead of looping on an unreviewed Xen (review M-9). A search gives
Xen the default back when it ends; one that could not leaves
`/root/evasion-tests/known-good/` and `orig/` behind on purpose, as the record
of what is still to put back.

**Fix.** `evasion-tests/restore_dom0.sh` from the search machine, or the steps
by hand in `evasion-tests/README.md` §5. `make xen` alone also reinstalls Xen
and resets the tree, but leaves the two directories, which the next search
refuses: delete them after it.

### `xen-rdtsc-poc.service` — `Dependency failed`, and no `RDTSC_POC` in `xl dmesg`

**Symptom.** After the first boot into a Xen from `make xen`, `systemctl
status xen-rdtsc-poc` shows `inactive (dead)` and `Job ... failed with result
'dependency'`; `systemctl --failed` lists `xencommons.service`. Xen and `xl`
work, but the guests' RDTSCs are not compensated.

**Cause.** The unit required `xencommons.service`. With `--enable-systemd`,
xenstored, xenconsoled and the QEMU disk backend are started by their own
units; `xencommons.service` is generated from the init script, repeats them,
and fails on every Xen boot (`qemu-system-i386: cannot create PID file: Cannot
lock pid file`), as it did on 2026-11-01 13:05 before this unit existed. That
failure is harmless; the dependency on it was not.

**Fix.** The unit requires `xenstored.service`, which `xl` needs. On a boot
where it already failed, check `xl dmesg | grep RDTSC_POC` is empty, install
the fixed unit and start it: it presses `d`, once.

### The guest freezes or crawls with RDTSC compensation on

**Symptom.** Xen booted with `rdtsc-poc=1`, the `d` key pressed
(`docs/architecture/rdtsc-poc.md`), a Linux guest under DRAKVUF. The trace
keeps receiving events, mostly the kernel's timer paths, but the workload hardly
runs: a test program that should run every 5 s runs once in 55 s, an injected
`sleep 10` takes most of a minute, the desktop stops redrawing. Nothing is
logged; the guest is not crashed, and `xl list` shows it using its vCPUs.

**Cause.** **The guest kernel's RDTSCs were compressed** (`RDTSC_KERNEL_ADJUST
1`, or any build that compressed every read). The guests run the `xen`
clocksource and clockevent: the kernel's clock is the TSC through pvclock, and
its timer deadlines are absolute Xen system time computed from that clock. A
kernel TSC behind the real one sets every deadline early; the timer fires, the
kernel finds it is not yet time, sets it again, and the guest spends its run
time in timer interrupts. Measured 2026-11-01 by the RDTSC search: every
variant compressing kernel reads froze or crawled both guests in every test;
program reads only ran at normal speed in every test.

**Fix.** Compress program reads only, which is the patch's design and default
(`RDTSC_KERNEL_ADJUST 0`): kernel, library and vDSO reads get the guest TSC. A
red pill compares its own two reads, so nothing it measures needs the kernel's
time changed. If a build that compresses only program reads still slows a
guest, look at `prog_pvclock` in the `t` dump: a compressed value is held at or
above pvclock's `tsc_timestamp`, and below it a clock read would wrap decades
forward.

### The Windows guest bugchecks `0x1e` within a minute of tracing with all plugins

**Symptom.** `xl dmesg` shows

```
(XEN) d96v2 VIRIDIAN GUEST_CRASH: 0x1e 0xffffffffc0000005 0 0x8 0
```

— `KMODE_EXCEPTION_NOT_HANDLED`, an access violation in kernel mode, here an
execute at address 0 — on the Windows 11 23H2 sandbox. Also `0x7f` (double
fault, kernel stack overflow), `0x139` and a bugcheck code that is not one
(`0x7d615f8c`, the low half of a kernel address). DRAKVUF itself usually keeps
running and exits at its timeout; once, 6 s in, it hung instead until killed.
The trace log ends normally and shows nothing: check `xl dmesg` for
`GUEST_CRASH` after every Windows run.

**Cause.** **Two DRAKVUF defects with the `sandboxd` Windows default set**
(syscalls, filetracer, fileextractor, memdump, apimon), diagnosed 2026-10-21 by
ablation, a crash preserved with `on_crash = 'preserve'` and fileextractor's
debug output. Both need fileextractor; apimon only slows the guest enough to
widen the windows, and leaving out filetracer or memdump made it worse.

- **During the trace** (`0x7f`, `0x139`, the bogus code; the records stop
  early). fileextractor reads a written file through a chain of kernel calls
  injected into the writing thread. When another thread of the process wrote
  to or closed the same handle mid-chain, fileextractor found the task by its
  handle and took that call for the return of its injected call: it read the
  result from the wrong registers — `ZwQueryInformationFile failed with status
  0xfffff8047db02a40`, an address, in `fileextractor_fail` — and restored or
  reused the registers saved on the other thread, moving this thread onto that
  thread's stack.
- **At the end of the trace** (`0x1e`; the records run to `-t`). Without
  `--wait-stop-plugins`, DRAKVUF asks each plugin to stop once and exits while
  fileextractor still has a call in the guest. The call returns to the hooked
  function's entry with no trap left to restore the thread, the function runs
  on the injected frame and returns into its zeroed home space.

The second hid behind the first: fixing the first let more chains run to the
end, and the default set went from crashing in 3 of 13 runs to every run.

**Fix.** Both. Measured on Dom0 2026-10-21, 60 s traces with a file-writing
workload, 8 runs each of the default set and the set without filetracer:
16 of 16 crashed with the first fix alone, 0 of 16 with both.

- fileextractor, `drakvuf` submodule at `b63f466`: a task whose injected call
  is in flight only advances on that call's return; another thread's write on
  the handle is replayed over the extracted copy afterwards, its close finishes
  the task afterwards. Also fixed on the way: a failed `ZwMapViewOfSection`
  left the thread on the injected frame.
- `sandboxd` passes `--wait-stop-plugins` (`guests.PLUGIN_STOP_WAIT`), and the
  trace phase budget covers the wait.

**With every plugin, the wait alone was not enough** (2026-10-21): Edge's
`msedge.dll` was still being copied, 64 KiB per three injected calls, when the
30 s ran out. DRAKVUF exits with status 7 and the guest bugchecks with the same
`0x1e`, in 5 of 6 runs. `--fileextractor-timeout` was documented as the time to
finish extractions but only checked at the next `NtClose`. In `b63f466` it ends
a running extraction at the return of its current call, and files are copied in
1 MiB chunks. `sandboxd` passes it below the wait
(`guests.FILEEXTRACTOR_STOP_TIMEOUT`). Every plugin, 12 runs on two guests:
0 crashes, and with 1 MiB chunks no extraction reached the timeout.

**Not reproduced since:** on 2026-10-20, older builds, the guest also crashed
with every plugin but fileextractor. Not diagnosed.

**Seen again 2026-11-01**, `0x7f 0x8` (double fault), in one of six al-khaser
runs with every plugin, Dom0's `drakvuf-dev` build at `4f6b311`, which has
`b63f466`. Just before it, `fileextractor_fail` records from `msedgewebview2`
writing the same file on two threads: the first defect's pattern. Not
diagnosed; DRAKVUF's parallel-events work since `b63f466` may have reopened it.
Those runs disable fileextractor and memdump since.

### Admission holds forever — one line per second, no clone, no error

**Symptom.** 170 consecutive admission holds, zero clones for the large job,
smaller jobs completing meanwhile. Nothing in the logs explains it because
**every individual decision is correct**.

**Cause.** Admission is greedy, and greedy admission starves the largest clone.
A Windows clone costs **6294 MiB** (`memory = 6144` plus `DOMAIN_OVERHEAD_MIB`)
against Ubuntu's and Android's 2198 MiB.

**Fix.** Until DRAFT-041's head-of-line reservation lands, **run Windows alone**.
Measured on Dom0 2026-08-20.

### `vmi-process-list -h` and `--help` do not print help

**Symptom.**

```
$ vmi-process-list --help
VMI_ERROR: Could not find a live guest VM or file to use.
VMI_ERROR: Opening a live guest VM requires root access.
Failed to init LibVMI library.
```

**Cause.** There is no help flag. `-h`/`--help` are parsed as *domain arguments*
and the tool tries to open a VM named for them.

**Fix.** Run it **bare** — `vmi-process-list` with no arguments prints the usage
block. This matters beyond convenience: the error above names root access, so
the natural next move is `sudo`, which produces the same output and sends you
looking for a permissions problem that does not exist.

### `VMI_ERROR: No entry in config file for <domain>-N-clone`

**Symptom.** `vmi-process-list` works against a template and fails against a
clone.

**Cause.** Clone domains have **no `/etc/libvmi.conf` stanza** — they are created
per run with generated names. Only the tracked domains are configured.

**Fix.** Pass the profile explicitly with `-j <profile.json>`. This is the same
reason the pipeline passes `-r` to `drakvuf`/`injector` everywhere rather than
relying on `libvmi.conf`, and it is why `sandboxd/stages.py` carries a
per-`TargetOs` profile path (`StageConfig.profiles`).

### `VMI_ERROR: JSON at /root/linux.json couldn't be opened!`

**Symptom.** `vmi-process-list` fails on a domain that DRAKVUF traces fine.

**Cause.** `/etc/libvmi.conf` points at paths that do not exist here —
`/root/linux.json` and `/root/sandbox_project/…`, the **old repository path**.
DRAKVUF is unaffected because it is passed `-r …/profiles/linux.json`
explicitly; `vmi-process-list` resolves through the config file and is not.

**Fix.** Rewrite `/etc/libvmi.conf` against the real checkout. Note the filename
is `linux.json`, **not** `ubuntu.json` — `CURRENT-STATE.md` §1.4 records it as
never renamed in the `linux` → `ubuntu` pass.

### A trace completed, the sample clearly ran, and its first seconds are missing

**Symptom.** `trace.log` is full of plausible events, the artifact set is
complete, the job is `completed` — and the beginning is not there. No `execve`
of the staged sample. No `openat` of the files it must have read to get
started. Library calls that begin mid-sequence. On a sample that unpacks and
exits quickly, possibly nothing attributable to the sample at all, with no
error anywhere.

**Cause.** **DRAKVUF injects before it arms its plugins.** `main.cpp` runs
`inject_cmd()`, then `start_plugins()`, then `loop()`, and `inject_cmd` returns
as soon as the injected `execve` has returned in the child
(`libinjector/linux/methods/linux_execve.c`, STEP4). Everything the sample does
between those two moments happens with nothing hooked, and nothing reports it:
the trace is not truncated, it just starts late.

This is also why `libmon` adopts already-running processes at startup rather
than waiting for an `exec` — its README says so, and names the residue: "a
process that does its work and exits inside that window is missed".

**Fix.** The sample is launched through a shell that waits
`sandboxd/guests.py::LAUNCH_DELAY` seconds first, so arming finishes while it
sleeps — `/usr/bin/sleep` on Ubuntu, `/system/bin/sleep` on BlissOS,
`ping.exe -n 5 127.0.0.1 >nul` on Windows. See
`docs/architecture/analysis-pipeline.md`, "Sample execution: the launch delay".

If a trace still starts late with the delay in place, the delay is shorter than
arming on this host. **Measure it rather than guessing**: the sample's own
`execve` is now an event in the log (`do_execveat_common`, `FileName` = the
staged path), and the span from the run's first event to that one is what
arming actually cost. Raise `LAUNCH_DELAY`; do not patch a per-guest row.

**On Windows, do not raise it** — there the sample starts late because the
whole launch is slow, the wait included, and a longer wait is a later start.
That is the entry "The sample did almost nothing in the trace window".

Two things that are *not* this symptom. A trace with **no** sample events at
all and no `execve` is a failed launch, not a late one — check the anchor PID
entries below. And on the Android APK path there is deliberately no delay: the
traced process is `am`, and the sample is a later zygote fork.

### `injector` reported a JSON error and then kept going

**Symptom.**

```
VMI_ERROR: JSON at profiles/android.json couldn't be opened!
VMI_ERROR: Undefined OS type!
Injector starting /system/bin/sh through PID 1 TID: 0
Process startup failed
rc=1
```

**Cause.** The profile path was wrong (relative path, wrong working directory).
**The JSON error is not fatal** — `injector` prints it, continues, attempts the
injection, and fails later for what looks like a different reason.

**Fix.** Read the *first* error, not the last. Use absolute paths for `-r`.

### `injector -c <folder>` starts nothing, with exit 0

**Symptom.** `injector: invalid option -- 'c'` and `Unrecognized option: ?`,
although its help lists `-c <current_working_dir>`. The exit code is 0, so a
script goes on.

**Cause.** `injector.cpp` handles `c` and documents it, and its `getopt` string
does not have it. `drakvuf` takes `-c` as described (Dom0, 2026-12-26).

**Fix.** With `injector`, begin the command with `cd /d "<folder>" &`. sandboxd
gives a working directory only to `drakvuf` (`guests._launch`).

### `injector` returns `STATUS:PrematureBreak` and `rc=124`

**Symptom.**

```
Injector starting /bin/true through PID 1490 TID: 0
[INJECT] TIME:… METHOD:ExecProc STATUS:PrematureBreak
Process startup failed
rc=124
```

**Cause.** `rc=124` is `timeout`'s exit code, not the injector's — the command
was wrapped in `timeout 30` and never returned. `PrematureBreak` means the
injection hit a breakpoint it did not expect, generally an anchor PID that is
not a valid vfork/execve source.

**Fix.** Check `INJECTION_PID` first. The anchor must exist **inside the memory
image**, must be unambiguous, and must belong to the user samples run as. See
the anchor entry below and `docs/runbooks/12-baremetal-trial.md` §D5.1.

`injector --help` documents `-I <injection thread>`, which the Linux path
describes as *"Injects to TGID Thread if ThreadID not specified"*.

### `systemctl stop sandboxd` — `Unit sandboxd.service not loaded`

**Symptom.** systemctl, `journalctl -u sandboxd`, `systemctl status sandboxd`
all report nothing.

**Cause.** **There is no systemd unit for `sandboxd`, anywhere in the repository.**
It runs in the foreground, started by hand.

**Fix.** `docs/CURRENT-STATE.md` §1.2 carries the exact invocation. **Source the
environment file first** — `python -m sandboxd.daemon` on its own exits
immediately, because `Settings.from_env` raises `SystemExit` when any required
variable is unset. That failure looks like a broken install and is not.

This exact mistake — assuming a unit existed — is one of the four wrong
assertions that caused `CURRENT-STATE.md` to be written.

### Admission holds repeat forever and resume after cleanup

**Symptom.**

```
[0] Holding: need 2198 MiB, 1211 available (free 10011, reserved elsewhere 0, host reserve 8800)
```

repeating once per second, continuing **after** a clone was successfully created
and again after cleanup.

**Cause.** Distinct from the Windows starvation entry above: here `free` is
10011 MiB but `available` is computed as 1211 against a `host reserve` of 8800.
The reserve is doing the constraining, not the clone.

**Fix.** Check `SANDBOXD_HOST_RESERVE_MIB` against what the host actually has
before concluding the pool is exhausted. Observed by the operator on the nested
host; **not re-measured since the migration**, where `total_memory` went
20479 → 32605 MiB and the same reserve is a much smaller fraction.

### A test domain on the bare bridge had no isolation at all

**Symptom.** A guest attached to `xenbr1` rather than `xenbr1.<n>` runs
normally, and **no isolation rule applies to it**.

**Cause.** The isolation rules match the `xenbr1.+` wildcard, which matches
`xenbr1.1`, `xenbr1.2` and so on and **deliberately does not match `xenbr1`
itself**. A throwaway config copied from `*_sandbox.cfg` inherits
`bridge=xenbr1` unless the VLAN suffix is added, so it lands on the bare bridge
— uncontained.

**Fix.** Give any test domain a VLAN sub-interface, or run it with no network.
**Nothing checks the attachment**, and nothing would report it — which is the
gap DRAFT-038 exists to close.

Harmless in the run that found it (a boot-and-anchor check, no sample), but
anyone repeating the procedure falls into it the same way.

### A clone got an address, and the sample "chose not to talk"

**Symptom.** An analysis completes, the clone booted and got an address, and the
pcap is empty. It reads as a sample that did nothing interesting.

**Cause.** The old shell launcher brought the bridge up and ran
`network-setup.sh` before launching the watcher. `sandboxd` replaced the
launcher but, for a time, **not** that call — #41 scoped it out on the
reasoning that "the launcher still does it", which stopped being true the
moment `sandboxd` ran instead. Nothing else creates `xenbr1.<n>`, the
`172.16.<n>.1` gateways, or the isolation chains.

**This is a false negative wearing the clothes of a result** — the worst failure
mode a sandbox has, because it produces a clean report.

**Fixed in `sandboxd`.** `daemon.py::provision_analysis_network` runs
`network-setup.sh` at every daemon start and refuses to start if it fails, so
this cannot recur through the normal path. It is kept here because **if a
previous `dirwatch` era left the interfaces in place it appears to work** — so
a host with stale interfaces and a `sandboxd` that somehow skipped the call
shows no symptom at all. Bring up `xenbr1` first; the script does not create
the OVS bridge.

**Related sizing trap:** `SANDBOXD_MAX_CLONES` and `network-setup.sh`'s argument
size the same thing from two sides — the VLAN pool and the `xenbr1.<n>`
sub-interfaces. Raise one without the other and a clone gets a VLAN with no
gateway, with the same symptom.

### `xl network-list` — `invalid domain identifier (rc=-6)`

**Symptom.** An `xl` subcommand rejects a domain that is running.

**Cause.** The domain's real name comes from `name =` **inside the `.cfg`**, not
from the filename or from whatever the procedure calls it. On 2026-08-12 the
config said `android_sandbox_test` while the runbook drove
`android_isolation_test`.

**Fix.** Keep the two in agreement, and check with `xl list` rather than
assuming. Harmless when a human notices; in an automated path it is a clone that
never gets checked and reports nothing.

### `lvremove` — `Logical volume ... in use`

**Symptom.** Removing a clone's LV fails immediately after `xl destroy`.

**Cause.** **`xl destroy` returns before the block device is released.** The
domain is gone; the device-mapper node is not yet.

**Fix.** Retry once. `sandboxd/clone.py` waits `DESTROY_SETTLE_SECONDS` (10,
measured on Dom0 2026-08-14) before its own `lvremove` for this reason — if the
retry is ever needed there, that wait is what regressed.

### `Invalid target name (too short)` after pasting a command from a script

**Symptom.** A line copied out of `network-setup.sh` produces
`iptables -I FORWARD 1 -j ""` and an error about the target name.

**Cause.** `$ISOLATION_CHAIN` is **internal to the script**. In an interactive
shell it expands to nothing.

**Fix.** Nothing on the host is wrong and **no rule was inserted** — the error
is a paste artifact. Run the script, or set the variable first. Quoted source in
a runbook is not a runnable command; this is why those blocks are marked.

### A `git pull` mid-run gave one sample two different script versions

**Symptom.** One analysis behaves as though its preconfig and its trace step
came from different commits — because they did.

**Cause.** **The C watcher spawned the worker scripts per sample, re-reading
them from disk each time.** A pull between the two handed that sample the old
`preconfig-` and the new `drakvuf-`.

**Applied to the deleted pipeline only.** Those scripts went on 2026-09-15.
`sandboxd` is one long-running process that imports its code once at startup,
so a mid-run pull cannot split a single analysis across two commits — it has no
effect until the daemon is restarted.

**Still don't pull mid-run.** A restart is how the new code takes effect, and
restarting with clones live is its own problem; `sandboxd`'s startup sweep is
what reconciles that, not the pull.

### Two watchers interfered with each other with no error message

**Symptom.** Clones colliding on VLANs, gateway addresses and isolation rules.
No symptom but the interference itself.

**Cause.** `dirwatch` derived each clone's VLAN from a **process-local**
worker-slot index, so two watchers allocated the same VLANs independently.

**Fix, and it is still live.** `sandboxd` allocates every VLAN from one
in-process table (`sandboxd/resources.py`), so two `sandboxd` instances cannot
arise — the single-instance lock refuses the second. And
`daemon.py::refuse_if_another_orchestrator_runs` still refuses to start when it
finds a running `dirwatch`: the source was deleted 2026-09-15, but it was a
compiled binary and one left installed on a Dom0 from before the migration
still allocates VLANs the old way. **Migration is a cutover, not
coexistence.**

### Windows first logon: `forcibly closed by the remote host`, then `The operation has timed out`

**Symptom.** On a fresh Windows golden install, `C:\Windows\Setup\Scripts\FirstLogon.log`
shows Chrome's `Invoke-WebRequest` failing with `Unable to read data from the
transport connection: An existing connection was forcibly closed by the remote
host`. Adobe and 7-Zip fail with `The operation has timed out`, and Adobe's
installer is then `not a valid application for this OS platform`, which means
the download was truncated. Python and the .NET downloads later in the same block succeed, the
block takes 2404 s, and the network works fine by the time anyone looks.
Chrome is not installed. The log does not say why: it shows `Installing
Chrome...` and nothing else, because `FirstLogon.ps1` discards `msiexec`'s exit
code. Seen 2026-11-01.

**Cause.** The Ubuntu and Windows golden VMs had **the same MAC on the same
bridge**: `mac=68:05:CA:55:6C:A3,bridge=xenbr0` in both Dom0 configs.
`scripts/xen-identity.py` drew one MAC per deployment and all four guest targets
used it. Two guests up at once on one bridge, both using one MAC, look like one machine to the bridge and
to DHCP, so each receives the other's traffic and drops or resets it. **Partly
diagnosed:** the shared MAC was confirmed on Dom0; that Ubuntu was running
during Windows' first logon was not checked. Not a DHCP race either: that fails
with `The remote name could not be resolved`, and these connections had opened.

**Fix.** Each guest has its own MAC, `scripts/xen-identity.py mac GUEST`. An
identity drawn before this hands its one MAC to Ubuntu, which keeps working
unchanged, and Windows draws a new one the next time `make windows_analysis_vm`
or `make setup_hooks_windows` writes its configs. Clones need nothing further:
see `docs/architecture/guest-identity.md` §3 for why they keep their guest's MAC.

### al-khaser still finds QEMU in `Enum\IDE` on a guest installed with the identity

**Symptom.** al-khaser's check 4097 (`Checking Enum\IDE and Enum\SCSI entries
for VM strings`) detects on a Windows guest installed after `make xen` with
the identity, though its disk is the identity's
(`IDE\DiskSamsung_SSD_870_EVO_500GB_..._2.5+____` in the trace) and the
config it was installed with had `ide-cd.model=`. Seen 2026-11-02, every run.

**Cause.** `Enum\IDE\CdRomQEMU_QEMU_DVD-ROM_______________________2.5+____`,
the drive the installer DVD was in, still in the registry (read from the golden
LV's `SYSTEM` hive). Windows names an ATAPI drive from its INQUIRY data, and
QEMU's `hw/ide/atapi.c` answers INQUIRY with vendor `QEMU`, product `QEMU
DVD-ROM` whatever the drive's model: `ide-cd.model` sets only IDENTIFY
PACKET's. The sandbox configs have no drive, and Windows keeps the key of
every device it has seen.

**Fix.** `make xen` applies `automation/qemu-xen-cdrom-inquiry.patch` to the
qemu-xen tree it builds, so the drive reports its model there too, and the
identity gives it a firmware revision and a serial in place of QEMU's `2.5+`
and `QM000NN`. A guest installed before keeps the key: reinstall it.
**Candidate, untested:** `pnputil /remove-device` on the drive's instance, in a
boot without the drive, then a new saved state.

---

### `[HIDSIM] [INJECTOR] Error renaming screen dump /run/xen/hidsim-N.ppm.part` on nearly every tick, and `--hid-monitor-gui` presses nothing

**Symptom.** A job's `trace.stderr` has the line above every second or so,
and dialogs stay on screen; once in a while `[HIDSIM] [MONITOR] "yes" at …`
shows a frame did get through (jobs a900801c, 27bd6c98, e5049989, 2026-11-15).

**Cause.** hidsim's QMP client sent a command and took whatever one `read()`
returned as its reply. QEMU also sends lines nobody asked for (events), and a
read may hold half a reply or two; once out of step, the screendump got the
previous mouse move's `{"return": {}}` at once, and hidsim renamed a frame
QEMU had not yet written.

**Fix.** In the fork's `hidsim/qmp/qmp_connection.cpp` (2026-11-15): each
command carries an `id`, replies are read as whole lines, and events and other
commands' replies are read past until the one with that id comes, or 10 s
pass. The rename message now carries `strerror`. `qmp/qmp_connection_test.cpp`
is a standalone test against a fake server (how to build it is at its top).

### A second run lists its hints but places none of them (32-bit Windows)

**Symptom.** The job's notes say "second run of …, with N functions … hooked"
and `located.second_pass.applied` is true, but apimon's `dll_loaded` for the
sample has `"Rva": { }` and no `api_called` record names a hinted function
(job 3a17acfb, a UPX-packed 32-bit Go program, 2026-11-15). Since 2026-12-30
the report says how many were hooked, `located.second_pass.placed`, from
apimon's and libmon's `hook_placed`, and `incomplete` names those that were not.

**Cause.** A hint's `when:` bytes are the function's first 16 as the first run
had them. 32-bit Go's functions begin `mov ecx, [tls_g]` with the slot's
absolute address; the image was at 0xA70000 in the first run and 0x1D0000 in
the second, so those 4 bytes differed and the code was never "there". The
packed file has no relocation table for the code it unpacks, so stagehints did
not know they move.

**Fix.** `stagehints.when()` marks as `??` any 4 (or 8) bytes holding an
address inside the image. Hints already stored keep the old bytes: submit the
sample again for a first run with new ones, then "Run again".

A packer that writes other code in each run has the same result, and nothing
fixes that. The job's notes say since 2026-12-29 that a function whose code is
not the same is not hooked. KNOWN GAP: they do not say how many were: apimon
writes no record of a hook it places after `dll_loaded`.

### A Go function named by signature is called with nonsense arguments

**Symptom.** `net/http.Get` in a garbled Go bot's second run, called 300 times
from one place with `Url="WriteTo"`, `"Int63"`, `"bxVErU"` -- method names, not
URLs (job b2c2771a, 2026-11-15).

**Cause.** The Go set's `net/http.Get` is "pass the string to a method of a
global", and another function of the program has those bytes. The callee check
only broke ties, and this match had no tie.

**Fix.** A Go-set name of a function that calls others now stands only if one
of those calls lands on the function the set says, named in the sample, and
none on another (`samplehooks._backed_by_calls`); functions that call nothing
keep the name their bytes give. On that bot it dropped `net/http.Get`,
`os.Rename` and `os/exec.(*Cmd).Run`; on a Go 1.22 program whose names are
known it kept 24 of its 26 listed functions, as before.

### A Go program has `located.go.table` and hundreds of functions, and `hooked` is 0

**Symptom.** The report's `located` names the program's Go functions with
`"how": "symtab"`, none is hooked, and the trace has no `api_called` record of
`net.Dial` or `os.Rename`. The same program stripped has them.

**Cause.** `go build` leaves the symbol table in. `samplehooks` took a name
from it first and dropped what Go's own function table says of the same
address, and only that table's entries are looked up in `go-hooks.txt`.

**Fix.** 2026-12-29: Go's table comes first (`samplehooks.locate_in`). A report
made before has no such calls of an unstripped Go sample; run it again.

### pafish reports mouse clicks, double clicks and both dialog checks "traced!" with hidsim selected

**Symptom.** Mouse presence, movement and speed pass; click activity, double
click activity, dialog confirmation and plausible dialog confirmation are
"traced!" (job 831d5f4c, 2026-11-15). `trace.stderr` has
`[HIDSIM] [MONITOR] "ok" at …` a dozen times at line ends of pafish's console,
and the console's title reads "Select …" at the end. pafish's own output is in
the trace: its `NtWriteFile` buffers to `\Device\ConDrv\Output`.

**Cause.** Three, all in the fork's hidsim. No click of its own
(`--hid-random-clicks` was not passed), and pafish waits 3 s for one and for
two within the double-click time. Its dialog's bold "OK" reached OCR as a
solid block: the text mask took the light inside of bold letters for ink. And
a console's repeated "… OK" was pressed instead, which starts a selection that
stops the program's output.

**Fix.** 2026-11-15: polarity-aware text mask, repeated labels are text,
frames every second and a found button interrupts a movement, random clicks
at the top edge for Windows (`guests.HIDSIM_CLICKS`). pafish's dialogs share
one timeout flag: the first must be pressed within 3 s or both checks fail.

### A sample still running at the end of an analysis has no procdump

**Symptom.** Every `procdump` record in the trace is `DumpReason":"TerminateProcess"`;
none is `FinishAnalysis`, whatever `--procdump-new-processes-on-finish` says
(jobs 295f5786, 831d5f4c).

**Cause.** DRAKVUF stops the wrapper plug-in `procdump2`, which did not pass
the stop to `win_procdump2` (upstream since #1769): the end-of-run dumps never
started.

**Fix.** The fork's `procdump2.h` passes the stop on to both parts
(2026-11-15). Ubuntu traces get end-of-run dumps from then on too.

### A Windows guest with `passthrough = "enabled"` takes minutes to do anything

**Symptom.** Every vCPU busy for minutes after `xl create` or `xl restore`, four
processes in `vmi-process-list` after three minutes of booting, `injector` says
`Process not found` or its program never answers. The same state with
`passthrough = "disabled"` is normal. With a device attached at `xl create` it
is normal too.

**Cause.** The guest's memory is uncached. Since Xen 4.21 `memory_type_changed()`
does nothing for a domain that owns no device, while the types still follow the
guest's MTRRs for any domain with an IOMMU, so pages mapped before the MTRRs are
on stay uncached. Upstream's, not one of our patches.

**Fix.** `scripts/xen-memory-types.py <domid>` has Xen work the types out again;
seconds later the guest is itself. sandboxd runs it on every clone whose config
has an IOMMU, `scripts/windows-gpu-template.sh` while it boots the template. By
hand it is needed after any `xl create` or `xl restore` of such a guest.

### `xl pci-attach` prints `Inappropriate ioctl for device`

**Symptom.** `libxl__device_pci_reset: write to
/sys/bus/pci/devices/0000:01:00.0/reset failed`, on attach and on destroy.

**Cause.** libxl resets one function at a time and the GTX 970 has no reset of
its own. The attach **worked** if the command exited 0 and `xl pci-list` shows
the device.

**Fix.** Nothing to fix. The card is reset through the port above it, `echo 1 >
/sys/bus/pci/devices/0000:00:01.0/reset_subordinate`, which sandboxd does before
and after every clone. Without it the next guest gets the card as the last one
left it.

### Xen logs `DMAR:[DMA Write] Request device [0000:01:00.0]` after an analysis

**Symptom.** A few lines with `reason 02 - Present bit in context entry is
clear`, when a clone that had the display card is destroyed.

**Cause.** The card was still writing when its domain went away. The IOMMU
refused the writes, which is what it is for. They stop at the reset.

**When it is a problem.** If they do not stop: the card was not reset. Any
domain holding it, or `xl pci-assignable-list` without it, says why.

### The display card's firmware changed

**Symptom.** The submit form no longer offers the graphics card. `sandboxd` logs
`the option ROM of 0000:01:00.0 CHANGED` or `the flash of …`, or `cannot be
read`, or `no copy of …`, and a job that had the card may say the same in its
notes.

**`no copy`.** None was made: runbook 19 §2. The check is from 2026-12-28, so a
host set up before that has none in `state/` until it is put there.

**`CHANGED`.** Someone wrote the card's flash after the copy was made: you, with
a firmware update of the card, or the sample of the job named in the log, which
had the card between two comparisons. If nobody updated it, take it for the
sample.

- **Do not reboot Dom0 with the card in it.** The host's firmware runs that ROM
  before Xen, and Secure Boot is off. Shut down, take the card out, then start.
- Keep `state/0000-01-00.0.changed-<sha256>.rom` or `.flash`: it is what the
  sample wrote.
- Write the original back with the card out of the PC: `restore-gpu-firmware.md`
  (not executed yet). Not from Dom0, where the rewritten card would take part in
  its own repair, and not the copy in `state/` as it is: the chip has another
  order.
- If Dom0 has booted with the card since, treat Dom0 as compromised.
- After an update of your own, or with another card, move the copies away and
  make them again.

**`cannot be read`.** Treated the same, because a sample can cause it. If the
message names CSM, the board's firmware setup has it on: turn it off. Otherwise
restart `sandboxd`, which resets the card and looks again.

### An analysis with the display card has a black, blank or frozen screen

**Symptom.** The screenshots are all one black 1920x1080 frame; or 640x480 of one
colour; or the wallpaper and no window the sample opened.

**Cause.** Two different ones.

- *Black, 1920x1080.* The template was saved with its display turned off.
  Windows does that after 5 minutes without input, and the template waits 20. A
  click in the live console brings it back, which is how to tell. Since
  2026-12-23 the template has no such timer (`misc/xen-vms/windows-no-idle.ps1`).
- *The others.* The desktop is on the card, and VNC shows the emulated display.
  Windows mirrors one on the other only for the pair of monitors it was told to.
  Either the template was built with `GPU_VIDEO=0`, and the report says so, or
  the monitor on the card is not the one it was built with, or is unplugged.

**Fix.** Build the template again, with the monitor that is going to stay on the
card (`docs/runbooks/19-gpu-passthrough.md` §3), and look at its screen before
saving it.

### `drakvuf exited 3`, "the sample was not seen to start", and a blue screen `CRITICAL_PROCESS_DIED`

**Symptom.** About one job in twenty of the display card's template, and one in
forty of the plain one, ends within seconds of DRAKVUF's start, `completed` and
with nothing in it. The last
screenshots are 640x480 and show the stop code; `trace.stderr` says `Guest … has
shut down: reboot` and `Process startup failed`; the trace is one line,
`PrematureBreak`. The next job from the same saved state works.

**Cause: known in part.** `services.exe` died of an access violation: in all six
crashed clones that were read before their teardown, `KiBugCheckData` was `0xEF`
with its `_EPROCESS`, exit status `0xC0000005`. It is the process the network
step injects into, seconds before. The injector takes over whichever of its
threads runs next and gives back its general registers; nothing in `libinjector`
saves the vector ones, so a thread that was interrupted rather than waiting gets
others back. **That last sentence is the explanation that fits the code, not a
proof.**

Measured on Dom0, 2026-12-23, clones of each saved state through `sandboxd`:

| Saved state | Crashed |
|---|---|
| `windows_gpu_sandbox`, clone with the card | 2 of 46 |
| the same, without the card | 5 of 72 |
| the same, with 12 s of running before the network step | 1 of 48 |
| `windows_sandbox`, same load | 0 of 88 |
| `windows_sandbox`, 2026-12-26, plain jobs and ZIP jobs | 6 of 255 |

So it is **not the card**, and it is not Windows' maintenance either: a state
saved with that off crashed 3 times in 48. Until 2026-12-26 it seemed to go with
the saved state; the last row, the same crash of the same process, says that
`windows_sandbox` has it too, if less often
(`verify-launch-command-and-zip.md`, "Guests that died").

**What to do.** Run the job again. KNOWN GAP: `sandboxd` does not do that by
itself, and reports the job as `completed`. Its report says since 2026-12-29
that it is not complete: `the trace: the sample was not started`. Since
2026-12-31 its verdict is `Incomplete` and no longer `Clean` or `Undetected`, so
the history's filter of that name finds such jobs.

# The platform, TLS and the tunnel

### `Empty reply from server` from a listener that is running

**Symptom.** `curl: (52) Empty reply from server` against a service that `ss`
shows listening, that `systemctl is-active` calls `active`, and whose log
records no error. Through `cloudflared` the same origin returns `502` — but
only to a caller Access has already authenticated, so an unauthenticated
`curl` at the public hostname shows `302` and looks healthy.

**Cause. The request used `http://` against a listener serving TLS.** uvicorn
started with `--ssl-certfile` reads the plaintext request line as a failed
handshake and closes the connection without replying. There is no error
because, from its side, nothing went wrong.

**Fix.** Match the scheme to the listener rather than guessing:

```bash
# <platform>: its LAN address. The API does not listen on loopback
curl -sS --cacert /etc/sandbox_platform/tls/ca.crt https://<platform>:8000/healthz
systemctl cat sandbox-api | grep -- --ssl-      # is TLS configured at all?
```

`--cacert` rather than `-k`: it answers the scheme *and* proves the certificate
covers the address dialled, which `-k` deliberately does not.

**Where it bites.** `cloudflared`'s `service:` must carry the same scheme as the
origin. Moving the browser listener to loopback (`platform-domu.md` §E4a) is an
address change, not a scheme change — `service: https://127.0.0.1:8000`, with
`caPool` unchanged, because `tls/issue-cert.sh` puts `IP:127.0.0.1` in every
server certificate it issues.

*Found 2026-09-06, moving the browser listener to loopback for issue #40.*

### `openssl s_client` reported `Verify return code: 0 (ok)` against plain HTTP

**Symptom.** A TLS verification check passes against a service that is **not
serving TLS at all**.

**Cause.** `Verify return code: 0 (ok)` means *nothing was rejected*. An empty
certificate chain has nothing to reject, so it reports what looks like success.

**Fix.** **Do not use `openssl s_client … | grep 'Verify return'` for this.** The
absent `subject=` and `issuer=` lines are the real signal — grep for those, or
use a `curl` pair that proves https answers and http does not:

```bash
curl -sk -o /dev/null -w "https: %{http_code}\n" https://<host>:9000/minio/health/live
```

*Source: `docs/runbooks/08-deploy-platform-lxc.md` step 19.*

### MinIO started on plain HTTP with `--certs-dir` right there in the argv

**Symptom.** MinIO is launched with `--certs-dir`, starts cleanly, **logs no
reason**, and serves plain HTTP. Indistinguishable from the flag being ignored.

**Cause. The parent directory was not traversable.** `/etc/minio` was
`root:root`, so `minio-user` could not descend into `/etc/minio/certs` no matter
what the certificates' own ownership said.

**Fix.** Check the parent, not just the leaf:

```bash
ls -ld /etc/minio /etc/minio/certs
su -s /bin/sh minio-user -c 'ls -l /etc/minio/certs/'
# if that second command cannot list, MinIO cannot read them either
chown root:minio-user /etc/minio && chmod 750 /etc/minio
```

*Cost three rounds of debugging on 2026-08-23.*

### `mc`: `http: server gave HTTP response to HTTPS client`

**Symptom.** `mc alias set local https://…:9000` fails immediately.

**Cause.** MinIO is still serving plain HTTP on that port. The alias is correct;
the server is not on TLS yet.

**Fix.** Finish the TLS step first. If `mc` instead rejects the *certificate*,
that is a different problem — it does not trust the internal CA. `mc --insecure`
proves that is the only fault; then install `ca.crt` into `~/.mc/certs/CAs/`
rather than leaving `--insecure` in a command someone will copy.

### `curl: (56) OpenSSL SSL_read: … unexpected eof while reading`, exit 56

> **The 8443 listener was retired 2026-09-15**, and with it client certificates:
> everything is on 8000. This entry is for a deployment that still has it.

**Symptom.** `curl --cacert ca.crt https://<platform>:8443/healthz` fails with an
unexpected EOF rather than a TLS error.

**Cause.** Port 8443 is the **mTLS** listener. The server closed the connection
because the client presented no client certificate. The error names EOF, not
authentication, so it reads like a network fault.

**Fix.** Pass `--cert` and `--key` as well. Port 8000 is the browser listener and
takes no client certificate — check which port you are on before debugging TLS.

**The same trap in `httpx`, and it is worth knowing the mechanism.** Under
TLS 1.3 the server completes the handshake **before** validating the client
certificate, so a *rejected* certificate looks like the connection simply
ending. An unexplained EOF from a TLS client is a rejected client certificate
until proven otherwise, not a network fault.

### `cloudflared tunnel ingress validate` says OK, and the site returns a Cloudflare error page

**Symptom.**

```
Validating rules from /etc/cloudflared/config.yml
OK
```

followed by `<title>Cloudflare Tunnel error | … | Cloudflare</title>` from
`curl`.

**Cause.** `validate` checks the **syntax and rule structure** of the config
file. It does not check that the tunnel is connected, that the origin is up, or
that the origin's certificate is acceptable.

**Fix.** Treat `validate` as a linter. Prove the path end to end with `curl`
against the public hostname, and check the tunnel's connection count.

### `{"detail":"invalid access token"}` after Cloudflare Access is configured

**Symptom.** Access lets the request through, and the API rejects the JWT.

**Cause.** The API validates the Access JWT itself against
`ACCESS_TEAM_DOMAIN` and `ACCESS_AUD`. A mismatch in either — or a token minted
for a different application — fails here rather than at the edge.

**Fix.** `systemctl show sandbox-api-browser -p Environment --no-pager` and
compare `ACCESS_AUD` against the application's audience tag.

### A 403 from the artifact path is the PASS, not a failure

**Symptom.** `curl` against `/analysis` with a valid Access token returns 403.

**Cause.** Access let the request through and **MinIO** refused it unsigned.
That is exactly right.

**Fix.** Nothing. The failure to look for is a **302** there, which means the
path rule is not matching and the request reached the API instead.

### `systemctl enable` succeeded and the service never listened

**Symptom.** A unit derived from another by `sed` enables without complaint;
only the original port is listening.

**Cause.** `enable` only creates a symlink, so it succeeds against a unit
systemd cannot start. The `sed` had deleted `--ssl-cert-reqs 2`, which is the
**last** line of a line-continued `ExecStart` — the only one without a trailing
`\`. Removing it left the previous line ending in a backslash with nothing
after it, and systemd rejected the unit.

**Fix. Do not derive one unit from another by text substitution** — the result
depends on line breaks in the original. Write the second unit out in full.
`systemd-analyze verify <unit>` catches this; `enable` never will.

### A drop-in was configured correctly and had no effect

**Symptom.** `systemctl daemon-reload` after adding a drop-in, and the check
still behaves as before — with everything looking correctly configured.

**Cause.** **A drop-in reaches a running process only on restart.**
`daemon-reload` re-reads unit files; it does not re-exec anything.

**Fix.** `systemctl restart`, then confirm with
`systemctl show <unit> -p Environment --no-pager` — and check it did *not* also
land on the neighbouring unit. *Cost a round on 2026-08-24.*

### Restarting one API service left the other running old code

> **There is one API service since 2026-09-15**, `sandbox-api`. Restart that; the
> rest of this entry is for a deployment that still has two.

**Symptom.** A Python change appears to have no effect for Dom0 while working in
the browser, or the reverse.

**Cause.** `sandbox-api` (mTLS, used by Dom0) and `sandbox-api-browser` (behind
the tunnel) are **separate processes of the same application**.

**Fix.** Restart both. **Python changes need a restart; Jinja templates do not** —
they reload on their own, so a template-only change that appears not to apply is
a different problem.

### `DATABASE_URL is not set` when running a migration by hand

**Symptom.** The migration runner refuses; the same service starts fine under
systemd.

**Cause.** **`su - platform` is a login shell** and inherits none of the
environment the systemd unit supplies.

**Fix.** Source the unit's environment file explicitly, or use
`systemctl show <unit> -p Environment` to see what it actually gets.

**The dangerous part is what still succeeds.** The `git pull` and the restart
both work, so **the API comes up running code against a schema that has not been
migrated** — `GET /api/v1/jobs/<id>` and the job page then 500, because
`_detail` selects `*` and reads a column that does not exist. A refused
migration is not a stopped deployment.

### `Client sent an HTTP request to an HTTPS server` against the API

**Symptom.** A health check fails with a scheme error, suggesting the API is
misconfigured or down.

**Cause.** The check was pointed at **port 9000, which is the object store**, not
the API — and the store is TLS here. So the error was about the wrong service *and* the wrong
scheme.

**Fix.** 8000 is the API, for browsers and for Dom0; 9000 is the object store,
behind nginx. Pointing `sandboxd` at 9000 produces a TLS error
that reads like a certificate problem rather than a wrong port.

**What it is not:** evidence the API is down.

### SQL quoting was eaten by an extra shell

**Symptom.** SQL sent through `pct exec` / `su` arrives mangled, and the error
is about something other than what you were testing.

**Cause.** `su - platform -s /bin/bash -c "..."` puts **an extra shell in the
middle** that consumes a level of quoting.

**Fix.** Use `runuser -u platform --`. `pct exec` passes argv, `runuser` passes
argv, and psql receives the SQL as one argument — **no shell ever parses it**.
For the same reason prefer an `information_schema` query over `\d`, whose
backslash has to survive every layer.

### `psql` reported `column "linux" does not exist`

**Symptom.** An `INSERT` intended to test an enum constraint fails with a
completely different error, hiding the result you were testing for.

**Cause.** **Double quotes are identifiers in SQL, not strings.** The shell
quoting was rewritten to escape `"` and the SQL string literals became column
references.

**Fix.** Single quotes inside SQL, and a heredoc rather than `-c` when the shell
quoting gets deep. The expected error was
`invalid input value for enum target_os: "linux"` — which is what the test was
proving.

### Migrations silently re-applied on every run

**Symptom.** The migration runner reports success each time and re-applies
everything it has already applied.

**Cause.** The database was created under the cluster's default **`SQL_ASCII`**
encoding. The container has no UTF-8 locale, so `initdb` defaulted to
`SQL_ASCII` and every database inherited it.

**Fix, and the order is the substance of it.** Encoding must be fixed *before*
any database exists — **a database cannot be re-encoded in place**, and
`template1` on such a cluster is `SQL_ASCII` too:

```bash
su - postgres -c "createdb -O platform -E UTF8 -T template0 sandbox_platform"
```

`-T template0` is required precisely because `template1` lacks the encoding.
Confirm before continuing:

```bash
psql -d postgres -tAc \
  "SELECT pg_encoding_to_char(encoding) FROM pg_database WHERE datname='sandbox_platform'"
# expect: UTF8   -- NOT SQL_ASCII
```

Recovering from this needed a rollback to a container snapshot, not a repair.

### `pip install 'websockets==16.1.1'` — `from versions: none`

**Symptom.**

```
ERROR: Could not find a version that satisfies the requirement websockets==16.1.1
(from versions: none)
```

**Cause.** `from versions: none` means the index returned **no versions at all**,
not that this version is missing — an index or network problem, not a pin
problem. Do not "fix" it by loosening the pin.

**Fix.** `httpx` resolved in the same command, so the index was reachable;
re-run and check the pin against what that Python actually supports.
`sandboxd`'s dependencies belong in a requirements file rather than a
hand-typed pip line copied out of a runbook.

### `proxmox-backup-client restore` — `File exists (os error 17)`

**Symptom.** Creating the target LV and then naming it as the restore target
fails with `EEXIST`.

**Cause.** `restore` **creates** its target file and refuses if the path already
exists. It is create-exclusive — not a permissions or device-type problem, which
is what the error looks like. Pre-creating the LV guarantees the failure, and
deleting it to satisfy the tool leaves nothing to restore *into*.

**Fix.** Use `-` as the target and stream onto the device. That also avoids
needing 64 G of scratch for an intermediate file.

### A backup step that backed up nothing

**Symptom.** A `pg_dump` runs, a container backup runs, and neither contains the
dump.

**Cause.** The dump was redirected to **`/tmp` on the host**, while the backup
captured the *container*. A container backup never sees the host's filesystem —
and `/tmp` is cleared on reboot besides.

**Fix.** Write the dump somewhere the backup actually collects, and verify by
listing the backup's contents rather than by observing that both commands
succeeded.

**The compounding failure is the one to learn from:** this was survivable only
while an earlier part was mandatory. When that part was made *optional* on space
grounds, this step was not revisited — leaving Postgres and MinIO with no backup
at all. **Changing a step from required to optional changes what every later
step assumes.**

### `git pull --ff-only` refused on the deployment

**Symptom.**
`error: Your local changes to the following files would be overwritten by merge`,
naming files nobody edited deliberately.

**Cause.** The deployment checkout accumulated local modifications. Separately,
`git push` from there fails with *"The key you are authenticating with has been
marked as read only"* — the deploy key is intentionally read-only.

**Fix.** The deployment is a **consumer** of the repository, not a place to
commit from. Inspect and discard local changes there rather than merging around
them, one file at a time by name. **On a Dom0 set up before 2026-12-31 four files
are not to be discarded**: the configs in `misc/xen-vms/`, which `make` wrote for
that host. Without them no job has a display ("Guest has not initialized the
display", above). `state/README.md` moves them to where git does not see them.

### `git reset --hard origin/master` on Dom0 refused: a cfg is `not uptodate`

**Symptom.** On Dom0, `git reset --hard origin/master` stops with

```
error: Entry 'misc/xen-vms/ubuntu.cfg' not uptodate. Cannot merge.
fatal: Could not reset index file to revision 'origin/master'.
```

although `git status` never listed that file as modified, before or after.
Hit 2026-11-04, the first step of `docs/runbooks/18-deploy-with-makefile.md`.

**Cause.** The four cfgs the Makefile writes — `misc/xen-vms/ubuntu.cfg`,
`ubuntu_sandbox.cfg`, `windows.cfg`, `windows_sandbox.cfg` — carry git's
**skip-worktree** bit in Dom0's index (`git ls-files -v` prints them with an
`S`). The bit makes `git status` and `git diff` ignore the working-tree copy,
which is how the tree looked clean while every `make *_analysis_vm` and
`make setup_hooks_*` rewrote those files. `reset --hard` normally overwrites a
modified file without comment, but git's up-to-date check is only bypassed for
ordinary entries: a skip-worktree (or assume-unchanged) entry whose
working-tree content differs from the index, and whose content differs between
the two commits, is refused with exactly this message. Here both held: the
tracked copies changed on 2026-11-03 (`vnclisten` to loopback), and Dom0's
copies differ from them anyway, because **the tracked files are stale against
the Makefile** — `shadow_memory = 32` tracked, `128` written; `ubuntu.cfg`
and `windows.cfg` tracked with 4096–6144 MiB and 2 vCPUs, written with 8192
and 4 — and because the Makefile writes **the deployment's identity** into
them (`scripts/xen-identity.py xl-cfg`): the guest's `mac=`, `smbios`,
`smbios_firmware`, `acpi_firmware`, `xen_platform_pci = 0`,
`device_model_args_hvm`, lines the tracked copies have never had. That gap is
what the bit was hiding.

**`git diff` lies about a skip-worktree file.** `git diff origin/master --
misc/xen-vms/ubuntu_sandbox.cfg` on Dom0 showed one line, `shadow_memory`,
because it compared the **index** copy with `origin/master`; the file on disk,
written by `make setup_hooks_ubuntu` on 2026-11-02, also carried the six
identity lines. Read the file, not the diff, before deciding what a reset will
cost.

**Fix.** Clear the bit on the four files, keep a copy of Dom0's versions, then
reset:

```bash
# DOM0
cd /root/drakvuf-multios-sandbox && git ls-files -v | grep -v '^H ' && git update-index --no-skip-worktree misc/xen-vms/ubuntu.cfg misc/xen-vms/ubuntu_sandbox.cfg misc/xen-vms/windows.cfg misc/xen-vms/windows_sandbox.cfg && git ls-files -v | grep -c '^S '
```

Expect the four `S` lines, then `0`. `docs/runbooks/18-deploy-with-makefile.md` §1.1 has the
reset that follows — a mixed reset and a checkout, because `reset --hard`
would also have deleted `.venv-sandboxd/` and `misc/iso/cidata/user-data`,
tracked only by Dom0's local commits — and then puts Dom0's copies of the two
clone templates back: the saved states of 2026-11-02 were made with them, and
a clone restored under the tracked ones, without the identity lines, has no
display and no network (seen 2026-12-23). The two files then show as modified,
and that is the honest state. Do not set the bit again, and **do not commit
them**: the identity is per deployment and unpublished by design
(`docs/architecture/guest-identity.md`), and these two files are the only
place it appears outside `state/`. **Since 2026-12-31 the Makefile writes them to
`state/xen-vms/`**, which git ignores, and `state/README.md` says how the four of
an older Dom0 get there.

### `make sandboxd` stops: `no guest fits on this host`

**Symptom.** Before it builds anything:

```
host-size: no guest fits on this host. One needs 8342 MiB, and 2096 MiB are there.
```

**Cause.** The host's memory less Dom0's, the platform's and 2000 MiB for Xen is
less than one guest takes. The lines below it have each number. Until 2026-12-31
the target only wanted more than nothing left, went through, and no job ever ran.
Three of them do not follow `Makefile.local` at once:

- **Dom0's** is what it has now. `DOM0_MIB` counts after `make xen` and a reboot.
- **The platform's** is what it was started with, if that is more. The message says
  so: `xl shutdown platform`, then `make sandboxd` starts it with `PLATFORM_MIB`.
- **The guest's** is that of the saved guests, once there are any. `GUEST_MIB`
  counts for them after `make setup_hooks_*` and a new `xl save`.

**Fix.** Smaller sizes: README.md, "The host's size".

### A `make web_vm` domain drops to the initramfs shell: its root label does not exist

**Symptom.** The domain `make web_vm` created is in `xl list` but never
answers ssh (`No route to host`). On its console (`xl console <VM>`) the
initramfs ends with `Gave up waiting for root file system device` and
`ALERT!  LABEL=<VM>-root does not exist.  Dropping to a shell!`. Hit
2026-11-04 with `VM=platform-test`, the throwaway of
`docs/runbooks/18-deploy-with-makefile.md` §3b.

**Cause.** An ext4 label is **16 bytes**. `web_vm` labels the two
filesystems `<VM>-root` and `<VM>-data`, and writes `root=LABEL=<VM>-root`
into the cfg's `extra` and both labels into the DomU's fstab. For a `VM`
longer than 11 characters `mkfs.ext4 -L` truncates the label —
`platform-test-root` became `platform-test-ro`, `platform-test-data` became
`platform-test-da` — and says so once, `Warning: label too long; will be
truncated to '...'`, early in a few thousand lines of debootstrap output. The
recipe does not check it, and the domain is created anyway. The default
`platform` is 8 characters and never hits this.

**Fix.** A `VM` of at most 11 characters; the retry used `ptest`. Destroy the
half-built domain and remove its two volumes by hand first (the runbook's 3b
has the block). Candidate for the recipe: refuse a `VM` longer than 11
characters before the first `lvcreate`, or compare `e2label` with the intended
label after each `mkfs.ext4`.

### `make sandboxd` stops at volatility3: local changes would be overwritten by checkout

> **Only on a checkout from before 2026-12-30's fix.** Since then the target takes
> its own patch out first.

**Symptom.** A `make sandboxd` on a Dom0 where it ran before stops before it builds
anything:

```
error: Your local changes to the following files would be overwritten by checkout:
	volatility3/framework/symbols/windows/pdbconv.py
fatal: Unable to checkout 'b365941f59f4f55843f21bf43ec0e9b7badf0dfc' in submodule path 'volatility3'
make: *** [Makefile:554: sandboxd] Error 1
```

**Cause.** The target itself. It switches volatility3 to pull request 650 and puts
`automation/volatility3-pdbconv.patch` into `pdbconv.py`. The next run updates the
submodules first, and git does not check the pin out over a changed file.

**Fix.** `git -C drakvuf/volatility3 checkout -- volatility3/framework/symbols/windows/pdbconv.py`
in the checkout, then `make sandboxd` again. If the message comes with the fix in
place, the file has an edit that is not ours: look at
`git -C drakvuf/volatility3 diff` before anything is taken back.

### `make win_installers` refuses the build: an installer's checksum did not match

> **Only on a checkout from before 2026-12-30.** Since then the target does not
> compare the installers with the list's hashes, by the owner's decision, and
> does not stop here. What follows is how it was while it did.

**Symptom.** `make windows_analysis_vm` (which runs `win_installers` first)
downloads an installer and stops:

```
/root/drakvuf-multios-sandbox/misc/iso/win-installers/googlechromestandaloneenterprise64.msi: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
make: *** [Makefile:660: win_installers] Error 1
```

Hit 2026-11-04 on the first Dom0 run of the target, one day after the pins in
`automation/win-installers.list` were recorded.

**Cause.** The list pins each installer's SHA-256, and Chrome's URL is an
unversioned redirect that serves whatever Google's current release is. Google
had replaced the file at 21:21 UTC on 2026-11-03 (`curl -sI`'s
`Last-Modified`), after the pin was taken that day, so the first Dom0
download got the newer release. That is the refusal working as designed: the
file is not used until the difference is understood. **The downloaded file
stays on disk**, so a re-run does not download again; it only re-checks, and
keeps failing until the hash is re-pinned or the file is deleted.

**Fix.** Understand first, then re-pin — never skip the check. What "understand"
meant here: download the same URL on a second machine the same day and compare
(`sha256sum` and size equal on Dom0 and in the development container:
`55edacd3…`, 171,970,560 bytes), check the vendor's `Last-Modified` against the
pin's date, and read the file's embedded version strings (`strings -n 8 … |
grep -E '^1[0-9]{2}\.0\.[0-9]{4}\.[0-9]{1,3}$'`). No Authenticode check is
available on Dom0 or in the container. Then change the hash in the list, with a
dated comment, and run the target again: it re-checks the file on disk and
goes on to the next installer. Until the commit carrying the new pin reaches
Dom0, the same one-line change there by hand (`git status` then shows the list
modified; `git checkout -- automation/win-installers.list` after the pull).

**The lasting fix, decided the same day: the lab's own mirror.** `make
win_installers_mirror` publishes Dom0's verified cache to a static directory
the platform's nginx serves on 9100 over the internal CA
(`automation/win-installers-mirror.conf`), and `win_installers` fetches from
there first, from the vendor only for a file the mirror lacks, with the same
hash check either way. A vendor's release then changes nothing until someone
re-pins on purpose. The first lab, and any newly added installer, still meets
the vendor once; that is where the refusal above belongs.

### `sandboxd` logs `Failed to process entry in preconfig.log` three times per job, and the job completes

**Symptom.** In the daemon's log, during a job's postprocessing:

```
ERROR sandboxd.postprocessing.indexer: Failed to process entry in preconfig.log
Traceback (most recent call last):
  File ".../sandboxd/postprocessing/indexer.py", line 34, in index_log_file
    entry = orjson.loads(entry_data)
orjson.JSONDecodeError: unexpected character, expected a JSON value: line 1 column 1 (char 0)
```

three times, then the artifacts upload and the job ends `completed (clean)`.
Seen on an Ubuntu job and a Windows job on 2026-11-04
(`docs/runbooks/18-deploy-with-makefile.md` EVIDENCE 5 and 6b-hooks); older logs most likely
carry it too.

**Cause.** The indexer parses every `*.log` in the job's results directory
as JSON lines (`indexer.py`, `analysis_dir.glob("*.log")`), and
`preconfig.log` is the preconfig stage's plain-text output
(`stages.py::PRECONFIG_LOG`), not a DRAKVUF plugin log. Each of its lines
fails to decode and is logged at ERROR, which makes a clean job read like a
broken one.

**Fix.** None needed: the indexer has not run since 2026-11-10, when CAPE's
processing replaced the chain it was in, and was deleted on 2026-12-27. A
daemon that still logs this runs older code.

### `make setup_hooks_ubuntu` ends with `Error 32` after every step succeeded

**Symptom.** The target writes `profiles/linux.json`, creates
`ubuntu_sandbox`, writes the cfg, boots `ubuntu_analysis_sandbox`, records
`SANDBOXD_INJECTION_PID_UBUNTU=1`, prints its two closing lines with the
`xl save` command — and `make` ends with
`make: *** [Makefile:878: setup_hooks_ubuntu] Error 32`. Hit three times on
2026-11-04, the first day the target ran as written. The same `32` shows
when a step really fails (a run against an existing `ubuntu_sandbox` failed
at `lvcreate` and still said 32), so the code tells nothing.

**Cause.** The recipe sets `set -e` and an EXIT trap that detaches the golden
volume's mounts and mappings, each command with `2>/dev/null`, ending in
`true`. The trap runs under the recipe's `set -e`: on a run that had already
unmounted and detached everything in order, the trap's first command,
`umount /mnt/boot`, exits 32 (not mounted), `set -e` ends the trap there,
and 32 becomes the shell's exit status. The `true` at the end was never
reached, and on a real failure the trap's 32 replaced the real code.

**Fix.** `set +e` as the trap's first command (Makefile, 2026-11-04), so
every detach runs and the recipe's own status is what `make` reports. A
`32` from a Makefile without that is a false failure if the two closing
lines were printed: check `xl list`, `profiles/linux.json` and the env file
before doing anything, and do not re-run the target over a running
`ubuntu_analysis_sandbox` — the second run fails at `lvcreate` because the
snapshot exists, and the third, after an `lvremove`, makes a new snapshot
and a new domain, so the twenty minutes of uptime start again.

### The Ubuntu autoinstall stops at `ubuntu-desktop`: `returned non-zero exit status 100`

**Symptom.** Over VNC, `make ubuntu_analysis_vm`'s install gets through
partitioning and the base system, `retrieving ubuntu-desktop` succeeds, and
`install_ubuntu-desktop/unpacking` ends in
`… 'system-install', '-t', '/target', '--assume-downloaded', '--', 'ubuntu-desktop']' returned non-zero exit status 100`,
a crash file in `/var/crash/` and `An error occurred. Press enter to start a
shell`. Hit 2026-11-12 with the same ISO, and the same user-data up to that
step, that built the 2026-11-04 image. The thin pool was not the cause
(`lvs`: 14.61 % data, 0.60 % metadata).

**Where the real error is.** Not in `/var/log/installer/subiquity-server-debug.log.*`,
which holds only subiquity's traceback, and not in
`/target/var/log/apt/term.log`, which is empty because apt could not open a
pty (`Can not write log (Is /dev/pts mounted?)`, a warning). It is in the
installer's journal, which lives in the guest's RAM, so **do not `xl destroy`
the domain before reading it**:

```sh
# INSTALLER SHELL (ubuntu_analysis VNC console, after pressing Enter)
journalctl -b -o cat | grep -B 30 'dpkg: error processing archive' | grep -v 'Can not write log'
```

With a Spanish keyboard over VNC, `loadkeys es` first made the keys type what
they say (2026-11-12).

**Cause.** On 22.04 `firefox` is a transitional deb whose preinst installs the
Firefox snap, and it does so through the **live installer's** snapd, not the
target's: the denials are in the installer's journal and the failed change in
its `snap warnings`. Firefox revision 9181, and the `mesa-2604` snap it pulls
in, run their hooks with Rust coreutils' `mkdir`, and AppArmor in the installer
does not allow the exec:

```
AVC apparmor="DENIED" operation="exec" profile="snap.firefox.hook.configure" name="/usr/lib/cargo/bin/coreutils/mkdir" pid=19465 comm="hooks-configure" requested_mask="x" denied_mask="x" fsuid=0 ouid=0
taskrunner.go:299: Change 4 task (Run configure hook of "firefox" snap if present) failed: run hook "configure": /snap/firefox/9181/gnome-platform/command-chain/hooks-configure-fonts: line 5: /usr/bin/mkdir: Permission denied
/snap/mesa-2604/123/meta/hooks/install: 4: mkdir: Permission denied
dpkg: error processing archive /tmp/apt-dpkg-install-wFYUKs/032-firefox_1%3a1snap1-0ubuntu2_amd64.deb (--unpack):
```

`snap warnings` in the same shell adds `snap "firefox" has bad plugs or slots:
kerberos-tickets (unknown interface "kerberos-tickets")`. **That Firefox's
stable channel moved onto the 26.04 runtime between 2026-11-04 and 2026-11-12
is inferred**: nothing in the repository changed before that step, and the
snap comes from the store at install time, unpinned.

**Refreshing snapd is not the fix.** The installer already had the current
stable snapd, and Firefox failed the same way under it (2026-11-12, by hand in
the failed installer):

```
ubuntu-server@ubuntu-server:~$ sudo snap refresh snapd
snap "snapd" has no updates available
ubuntu-server@ubuntu-server:~$ snap list snapd
Name   Version  Rev    Tracking       Publisher   Notes
snapd  2.78     28332  latest/stable  canonical✓  snapd
ubuntu-server@ubuntu-server:~$ sudo snap install firefox
...
- Run configure hook of "firefox" snap if present (run hook "configure": /snap/firefox/9181/gnome-platform/command-chain/hooks-configure-fonts: line 5: /usr/bin/mkdir: Permission denied)
...
/snap/mesa-2604/123/meta/hooks/install: 4: mkdir: Permission denied
...
- Connect firefox:gpu-2604 to mesa-2604:gpu-2604 (snap "mesa-2604" has no slot named "gpu-2604")
```

A bare `snap refresh` there refreshed `lxd`, `core20`, `subiquity` and `core22`
and changed nothing either.

**Fix — Candidate.** Firefox is kept out of the image (the operator's
decision, 2026-11-12): the autoinstall's `apt: preferences` pins `firefox` to
`-1`. In jammy-updates `ubuntu-desktop` and `ubuntu-desktop-minimal` only
*Recommend* it, and nothing in `main` *Depends* on it, so apt leaves it out and
installs the rest; `apt-get -s install ubuntu-desktop git curl python3`
against the jammy, jammy-updates and jammy-security indexes, with the same
preferences file, resolves 1562 packages with no `firefox` and no error. The
pin is written to the target as `/etc/apt/preferences.d/90curtin.pref` and
stays in the golden image. **The image has no browser.** Whether the
2026-11-04 image had a working one is unknown: the preinst installs the snap
into the installer's environment, so it may never have reached the target
(inferred, not checked; that image is gone). **Unproven until an image is
built by that target.** Rebuilding means the teardown in runbook 18 §6c first:
the target's `lvcreate` fails on the failed install's `vg-root/ubuntu`.

### `sandboxd` logs `KeyError: 'DumpsCount'` from `parse_memdump`, and the job completes

**Symptom.** During a job's postprocessing, at ERROR, a few times per job:

```
ERROR sandboxd.postprocessing.plugins.parse_utils: Failed to parse line 137 of .../memdump.log
  File ".../sandboxd/postprocessing/plugins/process_dumps.py", line 31, in parse_memdump
    "index": data["DumpsCount"],
KeyError: 'DumpsCount'
```

then `Filtered out 0 dumps.` and the job ends `completed (clean)`. Seen on
both Ubuntu jobs of 2026-11-04 (`docs/runbooks/18-deploy-with-makefile.md` EVIDENCE 5 and
6c-hooks), three lines each.

**Cause.** DRAKVUF's memdump plugin writes two shapes of `memdump` record.
A dump carries `DumpsCount`, `DumpAddr`, `DumpSize`, `DumpFilename`
(`drakvuf/src/plugins/memdump/memdump.cpp`, `keyval("DumpsCount", ...)`). An
event carries none of them: `RWX mmap detected` with `Address`, `Length`
and `Protection`, `Remote process memory write` with `TargetPID`, and the
record after it. `process_dumps.parse_memdump` reads `DumpsCount` from
every line, so each event record raises, is logged, and is dropped; the
dumps themselves are parsed. Nothing is lost but the events, which no
other consumer indexes either.

**Fix.** None needed: `process_dumps` has not run since 2026-11-10, when
CAPE's processing replaced the chain it was in, and was deleted on 2026-12-27.
A daemon that still logs this runs older code.

### `rdtsc_search.sh`: `dom0 has no fuser to check for a running sandboxd`

**Symptom.** The search's preflight compares the DRAKVUF sources, builds
them on Dom0, prints where the results go, then stops:
`ERROR: dom0 has no fuser to check for a running sandboxd: apt-get install
psmisc there`. Hit on the first search from this repository's scripts,
2026-11-04. Nothing on Dom0 needs putting back: the check comes before the
search keeps `make xen`'s package or touches GRUB.

**Cause.** The searches refuse to run while `sandboxd` holds
`/run/lock/sandboxd.lock`, because every reboot would kill its clones, and
`fuser` is how they look. It comes from `psmisc`, which Ubuntu Server does
not install and no Makefile target did; the requirements in
`evasion-tests/README.md` §2 named `git` and `gcc` only.

**Fix.** `apt-get install -y psmisc` on Dom0, then the search again. `make
sandboxd` installs it since 2026-11-04 and both READMEs name it.

### `sandboxd` stopped claiming after the mTLS listener was disabled

**Symptom.** Every queued job stays `queued`. The platform is healthy, the UI
answers, `sandbox-api-browser` is active — and no analysis host picks anything
up. On Dom0, `sandboxd` logs a connection error against `192.168.1.10:8443`
rather than a refusal, so it does not look like an authentication problem.

Worse, there may be nothing to read: `sandboxd` runs in the **foreground** with
no unit, so `journalctl -t sandboxd` is empty and the error is in a terminal
somebody may have closed.

**Cause.** `SANDBOXD_API` pointed at `https://192.168.1.10:8443`, the mTLS
worker listener, because that is what runbook 09 set when 8443 was the worker
channel. Retiring that listener (`systemctl disable --now sandbox-api`) removes
the endpoint the worker was configured to dial. Nothing on the platform side is
wrong; the worker is calling a port that no longer answers.

**Fix.** Repoint the worker **before** disabling the unit, not after, in
`/etc/sandboxd/sandboxd.env` on each analysis host:

```sh
SANDBOXD_API=https://192.168.1.10:8000
```

then stop and re-run `sandboxd` — a `git pull` alone changes nothing, because
it holds its modules in memory. `SANDBOXD_CACERT` stays: 8000 is HTTPS too and
its certificate still has to be verified. `SANDBOXD_CLIENT_CERT` and
`SANDBOXD_CLIENT_KEY` become inert rather than wrong — the browser listener
does not request a client certificate, and `Settings.from_env` only builds one
into the SSL context when both are set.

Hit on 2026-09-15 during
[runbook 17](runbooks/17-deploy-own-identity.md#11-retire-the-mtls-listener),
whose step 11 now repoints the worker first and whose prose used to assert the
opposite — that `sandboxd` reached `:8000` already and was unaffected.

---

### A job's Behaviour tab returns 500, and the log ends in `KeyError` from `lineage`

Every other tab of that job renders. `GET /ui/jobs/<id>/tabs?tab=behaviour` is
a 500, and `journalctl -u sandbox-api` ends:

```
  File "/opt/platform/src/platform/sandbox_platform/report.py", line 379, in lineage
    sample = full[target]
KeyError: 217
```

The number is the sample's `seqid`. It reads like a process missing from the
report and is not one: the process is there, and the forest built from the
report is what is empty.

**Cause.** A loop of parents in `report.json`. `swapper/0` (seqid 0) had
`parent_seqid` 1 and `systemd` (seqid 1) had `parent_seqid` 0, so no process was
a root and all 340 in the job were in no tree. One line of `procmon.log` made
the loop:

```
{"PID": 0, "PPID": 1, "ProcessName": "swapper/1", "Method": "send_signal", ..., "TargetProcessName": "/usr/sbin/anacron", "SignalStr": "SIGALRM"}
```

Every CPU's idle task is PID 0, and `swapper/1` has PPID 1 where `swapper/0` has
0. A signal sent while CPU 1 is idle is logged in that task's context,
`send_signal` has no parser of its own, and the generic branch of `tree_from_log`
read the line as `swapper/0` changing parent, which moved it under its own
child. It takes such a signal during the trace, so it is intermittent: one job
of the 14 on the platform that day.

**Fix.** Update the platform; the job need not run again. `Report._parents`
(`82cb3b0`) cuts a loop at its lowest seqid, so a report already stored renders
with `swapper/0` as its root. `Process.change_parent` (`950426b`) refuses a move
under a descendant, so a report postprocessed by an updated Dom0 has no loop. A
stored report keeps its data: that job's `swapper/0` still shows "child of"
`systemd` in its process details, which print `parent_seqid` as stored.

Hit on 2026-11-03, job `4d8c1c25`.

### A submission is refused with 402 although the balance is positive

**Symptom.** `account has 900 analysis seconds remaining, and its 3 unfinished
jobs may take 3780; submit again when one has ended, or cancel one`.

**Cause.** Working as intended since 2026-12-24. A job is charged when it ends,
so until then it is counted at the trace it asked for plus
`RUN_OVERHEAD_SECONDS`, twice for a second pass. Before, one second of balance
bought any number of jobs submitted at once. A submission whose upload never
came counts too, until it is cancelled or abandoned (20 minutes).

**Fix.** Wait or cancel; or give the account more seconds:
`UPDATE tenants SET balance_seconds = ...` (runbook 16).

### The Telegram bot says `This Telegram account has already been used to sign up`

**Symptom.** Somebody without an account presses /start and gets no code, or
their signup is refused with `that code is not valid, or has already been used`
although the code is new.

**Cause.** A Telegram account may try one signup (`MAX_SIGNUP_ATTEMPTS`,
2026-12-24), because each tells it whether an address is registered. The
address they tried was taken, by themselves perhaps.

**Fix.** Make the account with `create_user.py`, or let them try again:

```sh
# PLATFORM DOMU, as root -- Candidate, not run on the deployment yet
sudo -u postgres psql sandbox_platform -c \
  "UPDATE identities SET signup_attempts = 0 WHERE telegram_user_id = <their id>;"
```

### Setting up two-factor says `the code could not be sent to your Telegram account`

**Symptom.** On the account page, with the right password. The log has `could not
deliver a Telegram message to <id>: sendMessage: ...`.

**Cause.** With `TELEGRAM_BOT_TOKEN` set, an account linked to Telegram needs a
code from there to turn the factor on, and Telegram did not take the message.
`HTTP 403` or `HTTP 400`: a bot cannot write to somebody who never opened it,
which is so for every account linked with `create_user.py --telegram-id` until
they do, or the id is not theirs. `HTTP 401` or `HTTP 404`: the token is wrong. A
name such as `ConnectError`: the platform does not reach `api.telegram.org`.

**Fix.** The owner opens the bot in Telegram, presses Start, and tries again. With
registration closed it answers that registration is closed, which is all right: it
can write to them from then on. For a wrong id, `create_user.py <their address>
--set-password --telegram-id <the right one>`, or `--unlink-telegram`, after
which the password is enough.

### An account's authenticator and recovery codes are both gone

**Symptom.** Somebody has the password, is asked for a second-factor code, and
has neither the authenticator nor a recovery code. Or the authenticator on the
account is not theirs. A new password changes nothing about it.

**Cause.** Working as intended. Neither a reset nor `create_user.py
--set-password` removes a factor that is on, and since 2026-12-29 turning it off
on the account page takes a code too: with the password alone, whoever had
stolen that turned it off.

**Fix.** Make sure that it is them, by something other than the account: whoever
has their password asks the same. If somebody else had the password, set a new
one first (`create_user.py <their address> --set-password`). Then remove the
factor and its codes, which also ends every session:

```bash
# PLATFORM DOMU -- Candidate, not run on the deployment yet
cd /opt/platform/src/platform
sudo -u platform DATABASE_URL=postgresql:///sandbox_platform \
  .venv/bin/python create_user.py <their address> --remove-second-factor
```

It says `second factor removed from <their address>` and how many codes and
sessions went. `nothing changed` means that there is no such address, or that its
factor was not on.

### `make web_sandbox` ends with `Nothing was dropped`

**Symptom.** One of these two, and `make` ends with an error:

- `Postgres does not list its databases. Nothing was dropped: repair it and run this again`
- `This platform is not new, but Postgres has no database sandbox_platform. Nothing was dropped`

Both lines are from 2027-01-01 and were seen with stand-ins only. **A Makefile from before
that day says nothing in either case: it drops the Postgres cluster, with every job in
it, makes an empty one and can end with 0.** Don't run `make web_sandbox` from such a checkout
on a platform that holds data.

**Cause.** The target asks Postgres for its databases, to see whether this is a new
platform. For the first line there was no answer: the cluster is down, or is still
starting, after an upgrade of its package for example. `systemctl is-active
postgresql` says `active` all the same, because that unit only stands for the
cluster's own, `postgresql@17-main`. For the second line Postgres answered, and the
database is gone although the platform has an `api.env`, which is written after it. The end
of the line names what is there. The target drops nothing: on a platform without an
`api.env` it makes `sandbox_platform` beside whatever Postgres has.

**Fix for the first.** Look at the cluster, start it, and run the target again:

```bash
# PLATFORM DOMU, as root -- Candidate, not run on the deployment yet
pg_lsclusters; journalctl -u postgresql@17-main -n 30 --no-pager; df -h /var/lib/postgresql
systemctl restart postgresql@17-main && sudo -u postgres psql -lqt
```

If `pg_lsclusters` lists none, a run of an older Makefile may have ended between the old cluster and
the new. Only on a platform that never had jobs: `pg_createcluster 17 main --locale=C.UTF-8 --start`.

**Fix for the second.** Find out first where the database went: it can have another name in
the list above. Then rename it back, or make an empty one and put the last dump
into it, with the API stopped. The target finds it there and keeps it:

```bash
# PLATFORM DOMU, as root -- Candidate, not run on the deployment yet
sudo -u postgres createdb -O platform -E UTF8 --locale=C.UTF-8 -T template0 sandbox_platform
sudo -u postgres pg_restore --single-transaction -d sandbox_platform < DUMP
```

### The upload is blocked by CORS on a platform without the Cloudflare tunnel

**Symptom.** The UI opens at `https://<name>:8000` and signing in works, but
submitting ends with *"Could not reach the object store at … It is on a
different origin to this page, so the browser blocked the upload"*. The
browser's console names CORS and `Access-Control-Allow-Origin`.

**Cause.** The page came from port 8000 and the upload goes to the address in
`S3_PUBLIC_ENDPOINT`. A port is part of an origin, so those are two, whatever
the name. The design has one: something in front sends `/analysis` to the store
and the rest to the API. Until 2026-12-27 only the tunnel did that, so without
it nothing did.

**Fix.** Open the platform at `https://<SANDBOX_WEB>`, without a port.
`make web_sandbox` puts nginx there (`automation/web-front.conf`). README,
"Reaching it from a browser", has the name and the certificate.

**What is NOT the fix:** another origin in the bucket's CORS rule, or `:9000` in
`S3_PUBLIC_ENDPOINT`. It takes both, the browser has to accept the store's
certificate separately, and the store's port has to be open to every user.

### Every user behind the tunnel gets `too many attempts` at once

**Symptom.** Logins through the public name answer 429 for people who have not
tried yet, and the API's log says `<address> sent CF-Connecting-IP and is not
the proxy: ignored`.

**Cause.** `TRUSTED_CLIENT_IP_HEADER` is believed only from the platform's own
machine and from `TRUSTED_PROXY_ADDRESSES` (2026-12-24): before, any host on
the LAN could send the header itself and was never limited. `cloudflared` runs
on the platform DomU, so nothing has to be set. On another machine it is an
ordinary client, and everybody behind it shares its five attempts.

**Fix.** Name its address in `TRUSTED_PROXY_ADDRESSES` in
`/etc/sandbox_platform/api.env` and restart `sandbox-api`.

---

# Guest execution and samples

### `injector writefile exited 1` for a sample named after a variable

**Symptom.** A Windows job fails within seconds with `injector writefile exited 1`.
The sample's name has a variable of Windows in it, such as `%TEMP%.exe`.

**Cause.** `injector` expands variables in the path it writes to, so the file would
go to a directory that does not exist. Seen on 2026-12-30 with the installed engine
and with the one of the audit's fixes. A name with percent signs and no such
variable, `%nv6%.exe`, is copied and starts.

**Do.** Submit the file under another name. Nothing ran in the guest.

### `can't execute: Permission denied` for a file staged in Android external storage

**Symptom.** `injector -m writefile` succeeds, the file is present, `chmod 755`
appears to work — and `execve` is refused.

**Cause.** Two things, neither of them SELinux:

- `/storage/emulated` is mounted **`noexec`** — a VFS mount option enforced
  before any LSM hook.
- FUSE **synthesizes** the mode, so `chmod` does not stick: `chmod 755` left the
  file `-rw-rw---- root everybody`.

**Fix.** `GUEST_STAGING_DIR=/data/local/tmp` for Android, no subdirectory —
it already exists in the saved image, which the contract requires because
`injector -m writefile` does not create parent directories.

**Do not reach for permissive mode.** Neither cause is reachable by policy, no
`avc` denial is produced, and a permissive guest makes observed malware
behaviour unrepresentative.

**The tell that it worked:** `toybox: Unknown command /data/local/tmp/probe` is
a **successful execution** — toybox's own applet dispatch failing on an
unrecognised `argv[0]`. `execve` failures are reported by the shell instead.

*Source: `docs/checklists/android.md`, "Staging directory".*

### `injector`'s `FILE:` field is the Dom0 path, not the guest destination

**Symptom.** Verifying that a sample landed at `$GUEST_STAGING_DIR/<name>` by
grepping the `[INJECT]` line, and reading
`FILE:"/malware_processing/ubuntu/benign sample.sh"` — the **processing** path.

**Cause.** `injector` writes the **Dom0-side** path into `FILE:`. A
`grep -i writefile` therefore confirms nothing about the guest destination.

**Fix.** The guest destination appears only in `injector`'s own startup line:

```bash
grep -n 'Injector starting' "$LOG"
sed -n 's/^Injector starting \(.*\) through PID .*/[\1]/p' "$LOG"
```

The brackets are deliberate — they make leading and trailing whitespace visible.

**The follow-up grep was worse than ineffective**, and the shape generalises:
`grep -o '/home/carlos/Desktop/[^ "]*'` stops at the first space, so on a sample
named `benign sample.sh` it prints `/home/carlos/Desktop/benign` and **truncates
away the exact property the check exists to test**. Its output was never pasted,
so nothing caught it. A character class excluding space cannot verify a path
that may contain one.

### A sample filename reached the guest as shell metacharacters

**Symptom.** Quote, `$`, backtick or `;` in a submitted filename affecting guest
command construction.

**Cause.** `sample_name_admissible()` rejects only `/` and control characters.
Everything else reaches the guest.

**Fix.** Use the `sh -c '…' sh "$UNSAFE"` idiom so the value arrives as a
separate `execve` element. Sample-derived text may live in guest shell
*variables* and be used quoted; it may **not** reach the guest as text Dom0
pasted into a command. See `sandboxd/guests.py:449`.

### `monkey` aborted with exit 134

**Symptom.**

```
--- monkey ---
Aborted
monkey_rc=134
```

**Cause.** `app_process64` aborting before `main()` for want of the classpath
import. The Android preconfig script carried that import; the Android trace
script omitted it.

**Fix — and it is not "add the import".** With the import added `monkey` does
work, but the `am` wrapper works with **no import at all**, and `monkey` is
rejected on separate grounds: `ActivityManager.isUserAMonkey()` reports its
presence **to the sample**. Use `am`, never `monkey`. It was the wrong mechanism
twice over.

### An APK install "succeeded" in the pipeline and installed nothing

**Symptom.** `pm` and `cmd` threads visibly busy, and **zero** `/data/app/`
writes, no `dex2oat`, no package name anywhere in the trace. A checklist line
recorded "which of the four steps failed: none".

**Cause.** The guest collapsed under introspection overhead. The trace showed
Android declaring its own system apps unresponsive (`AnrMainProcessD`,
`AnrAuxiliaryTas`, an ANR temp file in `dump/`) and `CachedAppOptimi` freezing
app cgroups, against 43,116 syscall events from `system_server` alone in 120 s.

**Fix.** The install path was never at fault: the same APK, same `pm install`
line, on an **untraced** clone succeeded in **3 seconds** and resolved
`org.fdroid.fdroid`. That is a lower bound of **40× overhead** — and a true
lower bound, since the traced install was never observed to finish at all.

**The generalisable lesson:** when an in-guest operation does not complete under
tracing, re-run it untraced before debugging the operation. Also beware that
"package name resolved: `F-Droid.apk`" records a *filename*, not a package name.

### DRAKVUF printed its banner and hung — no syscall breakpoints, no hooks

**Symptom.** DRAKVUF starts, prints its version banner, and then nothing: no
`[SYSCALLS] Syscall table breakpoints set`, no plugin hooks, still running seven
minutes into a 120-second trace.

**Cause. The injection anchor was not schedulable.** `injector` has to catch the
target process **on a vCPU** — it waits for the PID to be scheduled so it can
hijack the register context and vfork/execve from it. A terminal editor sitting
at its prompt is blocked in `read()` on the tty, parked on a wait queue and
never scheduled, so `injector` waits forever and DRAKVUF never gets past
injection. Backgrounding does not help: `nano &` is stopped by `SIGTTIN` the
moment it touches the tty, which is equally unschedulable.

**Fix, and it is currently different per OS:**

| OS | Anchor | State |
|---|---|---|
| **Ubuntu** | **systemd, `INJECTION_PID=1`** | working well — keep it |
| **Android** | **a backgrounded `ping`** (`INJECTION_PID=3251`) | moved back off PID 1 |

**Android could not stay on PID 1.** Android's init does not provide a runtime
environment for `app_process64`, so the APK path had to build one — and the
anchor moved back to a backgrounded `ping` against **127.0.0.1**, chosen so
anchor traffic stays out of the per-sample pcap. `ping` is
self-scheduling and single-threaded, which is what the constraint below asks
for.

That reintroduces the two costs PID 1 had removed for Android: the PID must be
**re-derived after every template re-save**, and it is a process a sample can
see in `ps`.

> **Resolved by deletion, 2026-09-15.** The stale comment block lived in
> `automation/pipeline-android.env`, which set `3251` while the text above it
> still argued for PID 1 and claimed "Both OS families now anchor on their
> init". That file is gone. The value now lives in
> `StageConfig.injection_pids` (`sandboxd/stages.py`) with no contradicting
> text beside it — but the underlying rule is unchanged: **do not put Android
> back on PID 1.**

**Two anchors failed before this, from opposite directions, and the second is
the non-obvious one:**

| Anchor | Why it failed |
|---|---|
| `nano` (Android, 2026-08-17; Ubuntu, 2026-08-28) | blocked in `read()` on the tty, and saved **STOPPED** after taking `SIGTTIN`. Never scheduled |
| `gedit` (Ubuntu, 2026-08-29) | a GUI event loop **is** schedulable — but only once input arrives, and a restored clone has no keyboard or mouse. It injected only after a click in `vncviewer` |

systemd's `sd-event` loop is woken by timers with **no input at all**, which is
what makes it work where a GUI does not.

**Requirements for any anchor:**

| Requirement | Why |
|---|---|
| **Schedulable without input** | `injector` cannot hijack a process that never runs, and a clone supplies no keyboard or mouse |
| **Single-threaded** | `injector` targets the TGID thread unless `-I` names one; a multi-threaded process makes the target ambiguous |
| **Negligible CPU** | rules out `yes > /dev/null` and other spin loops |
| **Unique process name** | Android has **two** processes named `init` — PID 1 and one before `ueventd` whose PID moves every boot. Never auto-discover by name |
| **Stable across a template rebuild**, or re-derived every time | PID 1 is PID 1 in every image. Any other anchor must be re-read after each `xl save` |

**The failure is silent and unbounded.** `injector` has no timeout and prints
nothing while it waits, and the old watcher's uncounted retry turned that into
an endless clone/hang/kill loop. `sandboxd` bounds it — every phase has a
wall-clock budget (`sandboxd/timing.py`) and a job that overruns is torn down
and reported rather than retried forever — but the injection itself is still
silent. **A `vmi-process-list` match proves the task exists; it does not prove
it ever runs.**

### A stale `INJECTION_PID` after a template re-save

**Symptom.** `STATUS:PrematureBreak` and a timeout, against a template that
worked yesterday.

**Cause.** The anchor PID is valid **only for the `.bak` it came from**, and
`injector` attaches to whatever PID it is handed with no warning. Android's has
been 3163, 3164, 3174 and now 3251; Ubuntu's went 1415 → 1490 before moving to
PID 1. Injecting into 1309 — a PID from a previous boot — gave exactly this
signature on 2026-08-29.

**Fix.** Re-read the anchor PID after every re-save and write it back to
`StageConfig.injection_pids` in `sandboxd/stages.py` (was `INJECTION_PID` in
`pipeline-<os>.env` until 2026-09-15). **Ubuntu no longer needs this** because
PID 1 is stable in every image; **Android does**, having moved back to a `ping`
anchor.

**The template checksum goes stale with it.** After a rebuild, a `sha256`
mismatch against a previously recorded baseline is the **expected** result, not
evidence of corruption — `1844fc0a…` belongs to the pre-EthernetConfig Android
template. Record the new value as the baseline and update it wherever it is
quoted, rather than treating the mismatch as a fault.

### `injector readfile` fails with `syscall return code: -2`, but sometimes works

**Symptom.** An Android APK analysis fails in preconfig:

```
Failed at injector readfile -- injector readfile exited 1
  argv: ('injector', ..., '-m', 'readfile',
         '-B', '.../launch-component', '-e', '/data/local/tmp/.pm.tmp')
  syscall return code: -2
  Could not open file in guest
```

Resubmitting the same sample usually works. Observed 2026-09-04.

**It is rare** — not reproduced in 11 consecutive runs (operator, 2026-09-04).
Which also means a clean run does not demonstrate a fix: only a run that would
otherwise have failed does, and those cannot be arranged on demand.

**Check the injection PID in the argv before assuming this entry applies.**
Android's is `3251`. A paste showing **`-i 1`** is from a build between
2026-08-29 (`77909eb`) and 2026-08-31 (`921c04c`), when the anchor was briefly
PID 1 — a different failure, on an abandoned configuration, and not this one.
Two errors from the same pipeline can come from different builds, and the
anchor PID is what tells them apart.

**The injection is NOT the problem, and reading it as one wastes a day.**
`injector` attached to the anchor, ran in the guest, executed the syscall and
got a result back. `-2` is `-ENOENT`. The anchor PID is right, the anchor was
scheduled, and there is no VMI fault here: the handoff file simply was not
there yet.

**Cause. `execproc` returns when the guest shell STARTS, and a fixed sleep is
the only synchronisation Dom0 has** (`sandboxd/stages.py`, the APK branch of
`_preconfig`). The sequence is: install via `execproc`, sleep
`waits.apk_install`, then `readfile` the handoff.

The handoff is created by shell redirection on the install line
(`guests.argv_install_apk`), so it appears the instant that line begins. But the
line before it is `B=$(pm list packages)`, which talks to the package service
over binder — and on a freshly restored clone that service is not necessarily
up. Warm, it returns at once; cold, it blocks. **ENOENT therefore means the
guest shell had not reached the install line before the sleep expired.**

That is why it is intermittent and why a resubmit clears it.

**The wait was sized against the wrong variable.** `timing.py` records
`APK_INSTALL_WAIT` as *"3 seconds MEASURED for a 12 MB APK on 2026-08-17"* —
one measurement, on the nested host that no longer exists, timing the
**install**. It never covered the package service's post-restore cold start,
which is the part that varies.

**Fix.** Poll for the component instead of sleeping a guess — and poll for
**content that parses as a launchable component, not for the file existing.**

The handoff is written **twice**: `pm install` redirects its own output there
first (deliberately, so a failed install explains itself), and
`resolve-activity` overwrites it on success. An existence-poll therefore
succeeds on the install diagnostic and hands it on as if it were a component,
which `component_is_launchable()` rejects as "no usable launcher component" —
blaming the sample for a Dom0-side timing fault. That is the same misdiagnosis
the 2026-08-29 redirect fix existed to remove, arriving by a new route.

On deadline, read whatever the handoff holds and report *that*: it is the
install diagnostic, and it is the most useful thing available.

**Do not "fix" this by re-deriving the anchor PID, reverting the anchor to
PID 1, or raising the sleep.** The first two are answers to a different
failure — the injection worked. The third moves the threshold without removing
it, and the guest gets slower when two clones share the E-cores.

### `getent` is not available in the Android guest

**Symptom.** Ubuntu's DNS verification command has no equivalent on BlissOS.

**Cause.** bionic ships no `getent`.

**Fix.** `ping <name>`, which is the **stronger** test anyway: it resolves
through bionic → `netd`, the same path an application takes, and proves
resolution *and* reachability where `getent hosts` proved only the former.

**The cost, accepted 2026-08-29:** `execproc` inherits the anchor's credentials,
so **Ubuntu samples now execute as root** and privilege-escalation behaviour is
no longer observable **by default**. Since 2026-12-26 a job can choose to run
as the user: PID 1 stays the anchor and `setpriv` drops root at the launch
(`docs/architecture/analysis-pipeline.md`, "Whose rights the sample starts
with"). Android pays nothing here — its anchor was already root.

### An injection into a process of the Ubuntu desktop's user takes a minute, or fails

**Symptom.** `injector -i <pid>` with a process of the user waits 40 to 60 s, or
ends after about 90 s with `STATUS:PrematureBreak Process startup failed`.

**Cause.** The injector takes over a thread when it next runs, and an idle
desktop's processes hardly do. Measured on Dom0 2026-12-26: `gnome-shell` up to
49 s, `gsd-color` and `tracker-miner-fs-3` 38 to 61 s, `systemd --user` never.
PID 1 waits up to 26 s.

**Fix.** Inject into PID 1 and drop root there: `-e /usr/bin/setpriv -f --reuid
-f <user> -f --regid -f <user> -f --init-groups -f --reset-env -f <program>`.

### `-V runas` fails on a script or document

**Symptom.** `injector -m shellexec -V runas -e C:\…\x.js` ends after 40 s with
`PrematureBreak`; the same file starts without `-V`.

**Cause.** `runas` is a verb of the file type, and only programs and batch files
have it (Dom0, 2026-12-26).

**Fix.** Elevate `cmd.exe /c "<file>"`, as sandboxd does. And turn the consent
prompt off first, from `services.exe`: `reg.exe add
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v
ConsentPromptBehaviorAdmin /t REG_DWORD /d 0 /f`.

*Sources: the anchor blocks in `automation/pipeline-ubuntu.env` and
`automation/pipeline-android.env`, both deleted 2026-09-15. The surviving
record is `sandboxd/guests.py` and this entry.*

### The injection anchor was the wrong process, and nothing warned

**Symptom.** Injection targets a process that is not the intended anchor.

**Cause.** `INJECTION_PID` is a **number captured at save time**, and the anchor
is a backgrounded `nano` — chosen so the string `drakvuf` appears nowhere in the
guest, which is an anti-evasion decision. It exists only inside the memory
image; nothing recreates it on boot.

**Fix.** Three properties, each of which has bitten this project: it must exist
in the saved image, it must be **unambiguous**, and its user must be the user
samples run as (the Ubuntu preconfig injection builds its network-configuration
command with `sudo`).

**Do not build anchor auto-discovery on a process-name grep.** A guest that
happens to run a second `nano` gets the wrong process injected, and `injector`
does not warn.

### The trace's injection fails with `Could not create argv arrays`

**Symptom.** An Ubuntu job's `trace.stderr` is the banner and four lines:

```
1792822558.358529 DRAKVUF v1.1-3886574 Copyright (C) 2014-2024 Tamas K Lengyel
Could not create argv arrays
Could not create envp arrays
Doing premature cleanup
Process startup failed
```

`inject.log` reads `"Status": "PrematureBreak"`, at the trace's whole budget
from DRAKVUF's start (214.997 s, twice, with `-t 120`), and no plugin wrote
anything. DRAKVUF arms its plugins after the injection, so nothing else ran:
no procmon `Environment`, no Falco data, no sample. Seen in 2 of 4 jobs on Dom0
2026-10-24; the preconfig `injector` execproc of the same four jobs succeeded
every time.

**Cause — probable, not yet confirmed by a debug run.** After the injector
issues `vfork` it takes as the child the first process to reach its user mode
breakpoint whose parent is the anchor and whose name is the anchor's
(`libinjector/linux/linux_injector.c`, the `injector->fork` branch of
`check_userspace_int3_trap`). It checks neither RIP nor the address space. The
breakpoint is on the physical page of the code PID 1 was returning through, so
every process returning through that code hits it. The Ubuntu anchor is PID 1, and the user's `systemd --user` has
PPID 1, the same name (`/usr/lib/systemd/systemd`) and the same event loop: in
procmon of job `728fc4a8` it is PID 910, beside the injected child 1696 with
the identical PPID and name. On the 3-vCPU guest it can get there first. The
argv and envp writes then go to the buffer PID 1 mapped, which that process does
not have, and `cleanup()` gives it PID 1's registers. The real child is never
matched again, so the injection waits until `sandboxd` kills the trace — which
is why both failures ended at the same instant. Upstream has a FIXME on it
(`linux_execve.c`, "other child process for the parent").

**Fix.** drakvuf `2e7960e` on `develop` (2026-10-24), **not yet pushed,
pinned or deployed**: the fork branch also requires the target's address
space — a vfork child shares it; CR3 is compared without its PCID bits — and
`rax == 0`. Until it is deployed, a debug build (`-v`) confirms the cause:
`Child process pid:` names an existing `systemd --user` instead of a new
process.

### Linux memory dumps say `DumpPID: 0`

**Symptom.** Every record in a Linux job's `memdump.log` has `"DumpPID": 0`
while its `PID` is the real process — all 15 in job `728fc4a8`, 2026-10-24 —
and each dump's `.metadata` file has PID 0, PPID 0 and no `ProcessName`.

**Cause.** DRAKVUF fills `attached_proc_data` in only on Windows, where it is
the process a thread is attached to; on Linux it is left empty, and the thread
is in `proc_data`. memdump took the dump's process from it on both. The same
mistake sat in two places with no symptom in the logs, found by the same
review:

- **fileextractor** keyed the Linux files it tracks by `(0, fd)`, so every
  process shared one table by descriptor number: a write was appended to the
  dump of another process's file with the same number, and a pipe or socket
  written on that number by anyone made it skipped everywhere for a second. No
  merged dump in jobs `728fc4a8` and `8a1ae0ff` (1,456 and 494 dumps); a skipped
  write leaves nothing to find.
- **`make_hook_id`** keyed procmon's and filetracer's Linux return hooks by
  `(0, return address)`, so two threads in the same hooked function at once
  replaced each other's hook and one return was lost. None lost in those two
  jobs: every successful `execve` and user mode `clone` in `sysret.log` has its
  procmon record.

sandboxd's results were not affected by the dump PIDs: `process_dumps` and
capa read the record's `PID`, not `DumpPID` or the metadata file.

**Fix.** drakvuf `07d3f9c`, `3197c74` and `6a3c1b0` on `develop` (2026-10-24),
**not yet pushed, pinned or deployed**: Linux takes the process from
`proc_data` in all three, as the output formats already did. Code that keys on
a thread should do the same — `return_tracker.h` `thread_proc` is the pattern.

### An empty `FORWARD` chain read as proof a rule was rejected

**Symptom.** No DROP rules present, taken as evidence that an isolation rule had
been refused by the kernel.

**Cause. `iptables` rules are runtime state and nothing in this project
persists them.** `POSTROUTING` was empty too — and `MASQUERADE` is valid syntax
that would have installed without complaint. The empty chains meant only that
`network-setup.sh` had not run since the host last booted.

**Fix.** Before reading absence as rejection, check whether the provisioning
script has run at all since boot. Absence of a rule is not evidence about the
rule; it is usually evidence about the script.

### `ip link delete` did not remove `xenbr1`, and the test passed anyway

**Symptom.** A teardown step reports success; the bridge is still there.

**Cause.** **`xenbr1` is an OVS bridge**, so `ip link delete` cannot remove it —
and the step ended in `2>/dev/null || true`, which swallowed the failure.

**Why this one matters more than it looks.** The step existed to prove
`network-setup.sh` *fails safely with no bridge*. With the bridge still present
the script exited 0, and **a pass was recorded for a test that never ran** — a
false pass on precisely the check meant to catch unsafe behaviour.

**Fix.** `ovs-vsctl del-br xenbr1`. And do not terminate a teardown step with
`|| true` when the *next* step's meaning depends on the teardown having
happened.

### `iptables-save | wc -l` is a weaker idempotency test than it looks

**Symptom.** A rule count that is stable across three runs, read as proof the
script is idempotent.

**Cause.** A count **detects growth but not substitution** — a run that replaced
one rule with a different one scores identically. And a single recorded number
cannot show whether all three runs agreed.

**Fix.** `diff` the full `iptables-save` output between runs and record all
three.

### A job fails with `sample digest does not match the one admitted`

**Symptom.** The run ends `failed` before any clone is built. The daemon log
carries the expected and actual SHA-256.

**Cause.** The object in the store is not the one admission hashed. Since
2026-08-31 `sandboxd` verifies the digest the lease carries against the bytes
it actually downloads, and refuses rather than detonating something the report
would then misdescribe.

Two ways to get here, and they are not equally innocent:

- **Benign.** MinIO's retention rule expired the object and a different one now
  occupies the key, or an operator overwrote it by hand.
- **Not benign.** The presigned POST issued at submission stays valid for
  `upload_ttl` (900s) and the store permits overwriting, so a submitter can
  replace the sample *after* admission recorded its hash. That is the case this
  check exists for: without it, the trace, the verdict and the SHA-256 all
  describe a file that never ran.

The platform's own claim-time check compares the store's ETag, which for a
single-part upload is an MD5 — it makes the ordinary swap loud, but MD5
collisions are constructible, so it is not the guarantee. The SHA-256 check on
Dom0 is.

**Fix.** Do not retry blindly. Look at whether the job's `created_at` is inside
`upload_ttl` of the failure: if it is, treat it as a deliberate substitution and
keep the row as evidence. Re-submitting produces a fresh job id and a fresh
upload ticket, which is the correct response to the benign cases.

**Do not "fix" it by skipping the check.** A lease that carries no `sha256` is
also refused, deliberately: admission writes that column in the same UPDATE
that moves a job to `admitted`, so a claimable job without one is an impossible
state, and running it would mean detonating bytes nothing can identify
afterwards.

### A job fails with `unusable lease`

**Symptom.** `sandboxd` refuses a claim with `unusable lease: sample name
contains a path separator` (or `job_id is not a UUID`), and does not run it.

**Cause.** The platform sent a `submitted_filename` or `job_id` that cannot be
a single path component. Both become directory and file names under root on
Dom0 — `staging/<job_id>/sample/<filename>` is opened for writing and
`staging/<job_id>` is handed to `shutil.rmtree` — and `pathlib` offers no protection: an absolute
name replaces the join outright, and a relative one is not normalised.

The platform validates this at submission and its check is tight, so in
practice this means the two sides disagree about what a lease may say. Treat it
as a platform bug or, if the platform is not the one you deployed, as an
attempt to write outside the staging tree.

**Fix.** Look at the job row on the platform. Note that shell metacharacters in
a filename — `$`, backtick, `"`, `;` — are **admissible and must stay that
way**: a sample really can be called `a$(id).exe` and byte-exact delivery of
that name is part of what is analysed. What makes them safe is the
`sh -c '…' sh "$UNSAFE"` idiom in `guests.py`, not a name filter. Only path
separators, `.`/`..` and control characters are refused.

### The host runs fewer clones than it has VLANs, and capacity keeps dropping

**Symptom.** Fewer jobs run at once than there are VLANs, and the log has
`vlan N withheld` without a later `vlan N is clean and in use again`.

**Cause.** Working as intended, and the log says which VLAN and why:

```text
vlan 3 withheld after job <id>: cleanup was 'dirty: destroy'
vlan 3 stays withheld: windows_sandbox-3-clone. Tried again every 60 s
```

Since 2026-08-31 a teardown that did not finish keeps its VLAN out of the pool
instead of handing it to the next sample. Before that, `cleanup_status` was
recorded on the job row, logged, and ignored — a domain that survived
`xl destroy`, an LV that would not release, or egress rules that outlived
their revoke all had their VLAN recycled immediately. `ResourceTable.withhold`
existed for this and had no caller.

`cleanup was 'never reported'` is another matter: the run ended before its
teardown did, and the traceback is just above it in the log. Until 2026-12-24
it was also said of a clean teardown whose report the platform refused, which
is what cancelling a running Ubuntu job came to: the lease ran out, the job
was `interrupted`, and the VLAN was lost until the daemon's next start.

**Fix.** Do not raise `SANDBOXD_MAX_CLONES` to compensate — that hands out
more VLANs without fixing the ones stuck. Find the withheld VLAN in the log
and deal with what survived on it:

```sh
xl list | grep -- -3-clone          # a domain that outlived xl destroy
lvs | grep -- -3-clone              # a snapshot LV that would not release
iptables -S DRAKVUF_EGRESS_V3       # egress rules that outlived their revoke
```

The daemon does this itself every 60 s (`Daemon._reclaim_vlans`,
`sweep.reclaim`; until 2026-12-29 it took a restart): it destroys the domain,
removes the volume and the rules, and gives the VLAN back once `xl list` and
`lvs` name no clone on it and `iptables` has none of its chains. When one of
the first two does not answer it stays withheld. So a VLAN that stays out has
something on it that the same commands cannot remove by hand either; the second
log line names it, and that is the fault to look for. The teardown itself tries
`xl destroy` and `lvremove` again for ten seconds (`timing.DESTROY_SETTLE`)
before it calls a VLAN dirty.

`dirty: egress` specifically means `iptables -S` still answered for one of
that VLAN's chains after the revoke ran. Note that an emptied but undeleted
chain is harmless and still counts as dirty; that is deliberate.
`dirty: half-built clone` is a clone that failed to build and left its domain or
volume behind.

### A job reported `offline` and the capture shows it reached the Internet

**Symptom.** A report whose Network section reads `offline`, beside a pcap full
of real outbound traffic. `iptables -S DRAKVUF_EGRESS_V<n>` shows no chain for
that VLAN, which looks like confirmation that nothing was installed — and
nothing was.

**Cause.** A **wildcard rule left by an earlier `direct` run**, not a per-job
rule at all. `network-setup.sh <n> direct` writes
`-i xenbr1.+ -o xenbr0 -j ACCEPT` into `DRAKVUF_EGRESS` and a matching
`MASQUERADE` into `DRAKVUF_EGRESS_NAT`. Both name no VLAN, so every delete in
`sandboxd/egress.py::argv_revoke` — all of which name one — missed them, and
nothing removed them. The grant lasted for the host's uptime and applied to
every later job. `offline` was the worst-affected mode, not the safest: it
installs nothing, so it has nothing that could collide with a leftover, and
`argv_apply` returning `[]` means no `iptables -N` fails to warn you.

Fixed 2026-08-31. Look for it on any host that ran `ALLOW_DIRECT=1` before
that date without rebooting since.

**Fix.** `iptables -S DRAKVUF_EGRESS` and read the whole chain, not the
per-VLAN sub-chain. Anything there that does not end in `-j
DRAKVUF_EGRESS_V<n>` applies to every clone. `network-setup.sh` now prints
exactly those lines as a warning on an `offline` run, deletes the legacy pair
by exact spec on that same branch, and `sweep._revoke_egress` deletes it again
at daemon start. Note that a reboot also clears it — there is no
`iptables-persistent` here — so a host that has been restarted since the
`direct` run will look clean and was not.

**Do not fix it with `iptables -F DRAKVUF_EGRESS`.** That takes the per-VLAN
jumps with it and cuts the network of every clone currently under analysis,
mid-trace. Delete the one spec.

### FakeNet-NG started, logged its configuration, and bound nothing

**Symptom.** `fakenet -c /etc/fakenet.ini` prints its banner and
`Loaded configuration file: /etc/fakenet.ini`, then nothing. The process stays
up. `ss -ltnp | grep 38926` is empty, `ss -lunp` shows only `systemd-resolved`
on 53. No error, no traceback, exit code still 0 — every check that looks for
the process finds it running.

**Cause.** **The config file had no listener sections.** `Fakenet.parse_config()`
reads only the file passed to `-c`; `fakenet/configs/default.ini` is what it
falls back to when `-c` is *absent*, never something it merges in. Every
section other than `[FakeNet]` and `[Diverter]` is a listener, so a file
carrying only those two produces an empty listener table, and `start()`
iterates it zero times and returns.

Our `automation/fakenet.ini` was written from upstream's `default.ini` on the
belief that unset listeners stay at their defaults, and its header said so.
There is no such thing once `-c` is passed.

**Fix.** The listener sections are in `automation/fakenet.ini` and are not
optional; `sandboxd/tests/test_egress.py::test_fakenet_ini_starts_at_least_one_listener`
fails if they go missing again. Confirm at runtime rather than by reading the
file — `ss -ltnp | grep -E '38926|:80'` and `ss -lunp | grep -E '38926|:53'`
must both return listeners before a `simulated` job is submitted. sandboxd's
own launch probe checks 38926 only, so a missing DNS section would still pass
it.

### The simulated responder is listening, and answers nothing

**Symptom.** FakeNet is up and `ss` shows every port bound, but a clone in
`simulated` gets no reply to anything. `getent hosts` fails, `curl` connects
and closes with an empty response. FakeNet's own log shows either
`Error: 'NoneType' object has no attribute 'isProcessBlackListed'` or a bare
traceback ending in `getOriginalDestPort`, depending on which listener was
hit. Nothing in the report says the responder was broken — it reads as a
sample whose infrastructure was down.

**Cause.** **`DivertTraffic: No` is a path FakeNet-NG v3.5 does not run.** With
it set, `Fakenet.start()` leaves `self.diverter` at `None` and three call sites
dereference it unguarded: `get_top_listener()` asks the diverter for the
original destination port before the taste loop; `DiverterListenerCallbacks` is
constructed with `None` and forwards straight through, and all eight listeners
call `logNbi()` on every transaction; and `DNSListener.parse()` calls
`isProcessBlackListed()` as its first statement, before it decodes the query.
The DNS one is swallowed by a broad `except Exception`, which is why it fails
quietly.

We need `DivertTraffic: No` — its diverter installs a blanket `PREROUTING`
REDIRECT that would answer every analysis VLAN, including clones submitted as
`offline`. So the setting is not negotiable and the patch is not optional.

**Fix.** Apply `automation/fakenet-divert-no.patch` inside the venv FakeNet was
installed into, and re-apply it after any `pip install --upgrade`. Its header
has the command and the reasoning. Verify by asking the responder for something
that cannot exist:

```sh
dig +short @127.0.0.1 totally-not-real-c2.invalid    # expect: 192.0.2.123
```

An answer means the DNS path is whole. Silence with FakeNet running and the
port bound means the patch is not applied.

### `UnboundLocalError: local variable 'fn_addr' referenced before assignment`

**Symptom.** FakeNet exits at startup, before binding anything.

**Cause.** The same untested `DivertTraffic: No` path as above, at its very
first step: `fn_addr` is assigned inside the `diverttraffic == 'yes'` branch
and read outside it, by the loop that hands each listener its bind address.
Upstream issue
[#167](https://github.com/mandiant/flare-fakenet-ng/issues/167).

**Fix.** The first hunk of `automation/fakenet-divert-no.patch`. It binds
`0.0.0.0`, which is also the only correct value here: a `REDIRECT` rewrites the
destination to the **incoming** interface's address — a different gateway for
every VLAN — so a loopback bind would receive nothing from a clone. That
exposure is why `network-setup.sh` DROPs FakeNet's ports on the uplink.

### `SSLError: [SSL: CALLBACK_FAILED]`, with a `getcwd()` FileNotFoundError above it

**Symptom.** Two tracebacks per HTTPS connection. The first is reported as
*ignored*, which makes it easy to skip:

```
Exception ignored in: <bound method SSLWrapper.sni_callback ...>
  File ".../ssl_utils/__init__.py", line 207, in abs_config_path
    abspath = os.path.abspath(path)
  File "<frozen posixpath>", line 420, in abspath
FileNotFoundError: [Errno 2] No such file or directory
```

The second is the consequence — the SNI callback raised, so the handshake is
abandoned:

```
ssl.SSLError: [SSL: CALLBACK_FAILED] callback failed
```

Neither message names a directory, a path, or a configuration key.

**Cause.** **FakeNet's working directory no longer exists, and `cert_dir` was
relative, so it needed one.** Line 420 of CPython 3.12's `posixpath.abspath` is
`cwd = os.getcwd()`, and it sits inside `if not isabs(path):` — so it is
reached only for a relative path, and it fails only when the process's cwd has
been deleted.

Unset, `ProxyListener` falls back to `configs/temp_certs`
(`ProxyListener.py:57`). `SSLWrapper.__init__` resolves that once at startup
and `os.makedirs()` it under whatever directory FakeNet was launched from, so
the process carries a permanent dependency on that path. Every later
`create_cert()` re-resolves it, and the first one after the directory goes away
takes HTTPS down with it. The listener stays up and plaintext keeps working,
which is why this reads as a TLS bug rather than a path bug.

**Fix.** `automation/fakenet.ini` sets `Cert_Dir` to an absolute path in
`[ProxyTCPListener]`. An absolute path takes the `isabs()` branch, `getcwd()`
is never called, and where FakeNet was started stops mattering. FakeNet creates
the directory itself and `shutil.rmtree()`s it on a clean exit, so there is
nothing to provision and nothing in it to preserve.

`sandboxd/tests/test_egress.py` fails if the key goes missing or turns
relative, because nothing else would notice until a sample used TLS.

**The filenames in that directory were sample-controlled until 2026-09-04.**
`create_cert()` builds `os.path.join(cert_dir, "%s.crt" % cn)` where `cn` is
the SNI servername from the clone's own handshake. A `/` survives Python's
server-side SNI decoding — verified 2026-09-01 — so a sample choosing its own
SNI chose part of a path on the hypervisor, in a process running as root there.

Closed by change 6 of `automation/fakenet-divert-no.patch` and by
`automation/fakenet.service`'s `ProtectSystem=strict` / `ReadWritePaths=`.
**Closed in the repository, which is not closed on Dom0** — both halves are
files an operator installs, and a host that has not re-applied the patch and
reinstalled the unit still has the gap and looks no different while it does.
Runbook 13 step 6b's fourth grep answers which state a host is in.

**This entry used to say the gap was bounded because "writes into a directory
that does not exist fail rather than traverse". That reasoning was wrong, and
wrong in the reassuring direction.** It holds only for a parent that does not
exist. `/etc`, `/etc/ssl/certs`, `/root` and `/var/spool` all exist, so a
servername of `../../../../etc/ssl/certs/ca-certificates` traversed into one
of them and rewrote the host trust bundle. Two further things read as limits
and are not: the write happens inside the SNI callback, *before* the handshake
fails on the untrusted certificate, so the `tls-untrusted-cert` caveat never
stood between a sample and the disk; and the 64-character subject CN bound is
longer than that path needs.

It was also left unpatched on the grounds that nothing observed had exploited
it. That is the reasoning to distrust here — the earlier decision was
deliberate and written down, which is what made it reviewable, but "not
exploited by anything observed" is a statement about the samples that have run,
not about the guest-to-hypervisor boundary this lab exists to hold. Found by
the pre-push security review, 2026-09-04.

### `Inadmissible SNI '…'` in FakeNet's journal, once per TLS connection

**Symptom.** `journalctl -u fakenet` carries a warning naming a servername that
looks like a path, a certificate subject, or binary, and the certificate the
clone was served has CN `fakenet.flare` rather than the name it asked for.

**Cause.** Change 6 of `automation/fakenet-divert-no.patch` working. The
servername is chosen by the sample, and this is what a sample trying to name a
file on Dom0 looks like from the outside.

**Fix.** None — this is evidence, and belongs in the report. The connection is
not dropped: an inadmissible name is treated as an absent one, so the handshake
proceeds with the default certificate exactly as it would for a client that
sent no SNI at all.

**Do not "fix" it by relaxing the check.** The one legitimate value it turns
away is an internationalised domain name, which reaches the callback already
decoded out of punycode; the cost there is a certificate CN, on a certificate
no guest trusts anyway.

### The FakeNet patch was re-applied and the new changes are still missing

**Symptom.** `automation/fakenet-divert-no.patch` gains a change, Dom0 pulls,
the patch is re-run, and the old symptom persists exactly. The re-run looks
like a no-op that was already done:

```
patching file fakenet/listeners/ProxyListener.py
Reversed (or previously applied) patch detected!  Skipping patch.
3 out of 3 hunks ignored -- saving rejects to file ProxyListener.py.rej
```

**Cause.** **`patch --forward` skips the whole FILE, not the applied hunk.**
Having recognised the first hunk as already applied, it abandons that file and
every later hunk in it — including the ones that are new. It exits 1 and leaves
`.rej` files, but the message reads as reassurance rather than as failure.

A partly-patched tree therefore survives re-patching unchanged. Confirmed
2026-09-02 by reconstructing a venv carrying changes 1–3 and applying the
five-change patch to it: nothing moved.

The line number in a traceback is the quickest way to tell which changes a venv
has, because each one shifts the ones below it. `remote_sock.setblocking(0)` is
at line 245 in pristine v3.5, at 250 with changes 1–3, and does not exist at
all once change 5 lands.

**Fix.** Reinstall, then patch. Never patch on top of a patch:

```sh
SP="$(/opt/fakenet-ng/bin/python -c 'import fakenet, os; \
    print(os.path.dirname(os.path.dirname(fakenet.__file__)))')"
/opt/fakenet-ng/bin/pip install --no-deps --force-reinstall \
    'git+https://github.com/mandiant/flare-fakenet-ng@v3.5'
patch -p1 --forward -d "$SP" < automation/fakenet-divert-no.patch
```

Then verify by content rather than by the patch's own output, since that output
is what misled in the first place — the `grep -c` checks are in the patch
header and in runbook 13 step 6b.

### `Hunk #1 FAILED at 137 (different line endings)` on `ssl_utils/__init__.py`

**Symptom.** `fakenet-divert-no.patch` applies to every other file and fails
one, change 6 — the SNI fix:

```
patching file fakenet/listeners/ssl_utils/__init__.py
Hunk #1 FAILED at 137 (different line endings).
```

and `grep -c "Inadmissible SNI"` on the installed file is 0. Seen 2026-10-21
in the development container, after the patch's header text was edited.

**Cause.** Upstream's `ssl_utils/__init__.py` has CRLF line endings, so that
hunk's 45 lines end in `\r\n` in the patch. An editor that normalises line
endings when it saves rewrites them as `\n`, anywhere in the file — editing only
the header was enough. The other files are LF, so their hunks still apply
and the run looks almost right.

**Fix.** Restore the file from git and make the change byte for byte, or with
an editor set to keep line endings. Check before committing:

```sh
grep -c $'\r' automation/fakenet-divert-no.patch    # 45
```

`make sandboxd` fails on that file's `grep -c` if this slips through, which is
why those counts are hard checks there rather than output to read.

### `OSError: [Errno 9] Bad file descriptor` from FakeNet's proxy, on HTTPS only

**Symptom.** A clone in `simulated` completes a TLS handshake — the guest
reports something like *"Connected but unable to verify the issuer's
authority"*, so it got that far — and FakeNet then prints:

```
  File ".../fakenet/listeners/ProxyListener.py", line 250, in handle
    remote_sock.setblocking(0)
OSError: [Errno 9] Bad file descriptor
```

Plaintext HTTP is fine. Appears only once handshakes start succeeding, so it
shows up *after* the certificate-rejection problem below is understood, never
before.

**Cause.** **`wrap_socket()` detaches the socket it is handed.** CPython builds
the `SSLSocket` with `fileno=sock.fileno()` and then calls `sock.detach()`, so
the original object is left at fd -1 and every later call on it fails.
Reproduced on a loopback handshake 2026-09-01:

```
before wrap: remote_sock.fileno() = 4
after  wrap: remote_sock.fileno() = -1
             ssl_remote_sock.fileno() = 4
```

Upstream goes on using `remote_sock` for `setblocking()` and for the `select()`
in the relay loop. The `recv`/`send` calls inside that loop already branch on
`ssl_remote_sock`, which is why only those two are wrong — and why the bug is
invisible for plaintext, where nothing was ever detached.

**HTTPS through the proxy has therefore never worked in v3.5**, with or without
a trusted CA. It was masked by the certificate rejection below: a client that
refuses the certificate never reaches this line.

**Fix.** Change 5 of `automation/fakenet-divert-no.patch`, which uses the
wrapped socket from that point on. The same hunk also checks
`ssl_remote_sock.pending()` beside `select()`'s readability, because `select()`
polls the raw descriptor and cannot see bytes already decrypted into the SSL
object's buffer — a TLS request larger than `BUF_SZ` would otherwise reach the
listener truncated and silent.

### `ssl.SSLError: SSLV3_ALERT_BAD_CERTIFICATE` from FakeNet, once per connection

**Symptom.** A Python traceback in FakeNet's output every time a clone in
`simulated` opens an HTTPS connection, ending in:

```
  File ".../fakenet/listeners/ProxyListener.py", line 222, in handle
    ssl_remote_sock = self.server.sslwrapper.wrap_socket(remote_sock)
ssl.SSLError: [SSL: SSLV3_ALERT_BAD_CERTIFICATE] sslv3 alert bad certificate
```

Plaintext HTTP through the same proxy works, so it looks like FakeNet's TLS
support is broken.

**Cause.** **It is not FakeNet failing — it is the guest refusing.** That alert
is sent by the *client*; FakeNet's server raised it while receiving the clone's
answer to its certificate. `automation/fakenet.ini` sets `Static_CA: No`, so
FakeNet mints a self-signed certificate from an ephemeral CA the guest's trust
store has never seen, and any client that validates rejects it.

The traceback rather than a message is separate: `wrap_socket()` raises into a
`socketserver` worker thread with no handler, so the default error handler
prints the stack. TLS is the common path for real samples, so unpatched this
fills the log with what reads as a crash.

**Fix.** Two halves, and the first is the one that matters.

*Disclose it.* `simulated` exits must declare `tls-untrusted-cert` alongside
`no-real-internet`. The report then says HTTPS was refused rather than showing
a sample that did nothing — which is the confident false negative DRAFT-057
exists to prevent. Runbook 13 step 7a proves both halves: validation fails,
`--no-check-certificate` succeeds, so the TLS path is sound and only the trust
decision failed.

*Quieten it.* The fourth change in `automation/fakenet-divert-no.patch` catches
the error and logs one line naming the client address.

**Do not install FakeNet's CA in the guest.** It would make HTTPS work, and it
would put a permanently enumerable entry in the trust store — a well-known
sandbox-detection check — as a persistent modification to a golden image.
Trading a disclosed limitation for a detection signal is the wrong direction.

### A firewall rule tested from the host it protects, and the test passed either way

**Symptom.** An uplink DROP is verified by probing the host's own LAN address
from that host. `nc -z -w3 192.168.1.6 38926` reports
`Connection ... succeeded!`, which reads as the rule being absent or broken.

**Cause.** **A host's own address routes over loopback.** `ip route get
192.168.1.6` on that host answers `local ... dev lo`, so the packet arrives on
`lo` and a rule written `-i xenbr0` cannot match it. The probe measured the
loopback path and said nothing about the LAN.

The same probe misleads in the other direction just as easily. `dig +short
@192.168.1.6 example.com` returned `connection refused` on Dom0 on 2026-09-01,
which looks like the guard working — but nothing binds UDP/53 on that host at
all, so `refused` is also exactly what an unfirewalled host returns. Neither
result carried information.

**Fix.** Two checks, and the cheap one first.

On the host, confirm the rule names the interface that actually receives the
traffic — `ip -4 -o addr show` against `iptables -vnL DRAKVUF_INPUT`. A guard
aimed at an interface that never sees LAN traffic is a guard that has never
worked, silently, for every rule sharing that shape.

Then probe from a **different machine** and read the DROP rule's packet
counters afterwards. Rising counters are positive evidence; a timeout alone is
equally consistent with a wrong address or an unplugged cable.

**Do not "fix" it by dropping the port on `lo`.** For FakeNet specifically that
breaks the fake Internet: its proxy hands every tasted connection to
`localhost:80`, so the loopback path is load-bearing.

Related: *An empty `FORWARD` chain read as proof a rule was rejected*, and *A
containment claim was written up without being tested*. Same family — a check
whose passing condition is also its failing condition.

### A `routed` clone gets ICMP host unreachable and the tunnel carries no data

**Symptom.** The tunnel is up and handshaking, `sandboxd` offers the `routed`
exit, `iptables -S DRAKVUF_EGRESS_V1` and `ip route show table 1001` both look
right — and the clone reaches nothing. A capture on the tunnel interface shows
each query followed microseconds later by an ICMP error, on a retry cadence:

```text
18:14:19.942649 IP 10.99.0.1.38119 > 1.1.1.1.53: 7359+ A? ntp.ubuntu.com. (32)
18:14:19.942659 IP 172.16.1.1 > 172.16.1.2: ICMP host 1.1.1.1 unreachable, length 68
18:14:23.988009 IP 10.99.0.1.47447 > 1.1.1.1.53: 23023+ AAAA? api.snapcraft.io. (34)
18:14:23.988020 IP 172.16.1.1 > 172.16.1.2: ICMP host 1.1.1.1 unreachable, length 70
```

`wg show` confirms it: `transfer: 92 B received, 276 B sent` is keepalives and
nothing else.

**Cause.** **`AllowedIPs` is WireGuard's routing table, not a filter.** The
peer is selected by longest-prefix match on the destination, and a destination
matching no peer is rejected at the device with `EHOSTUNREACH` before anything
is encrypted. With `AllowedIPs = 10.99.0.0/24` and `sandboxd`'s `default dev
wg0`, every Internet-bound packet is handed to `wg0` and bounced there — the
kernel then generates the ICMP error, which is why it trails the query by ten
microseconds rather than by a round trip.

The 10-µs gap is the tell. A genuine unreachable from a real router cannot
arrive faster than the path allows.

**Fix.** Widen the Dom0 side to the destinations the exit is meant to carry —
for a full tunnel, `AllowedIPs = 0.0.0.0/0`.

**And set `Table = off` in `[Interface]` in the same edit.** wg-quick's default
`Table = auto` reacts to a `0.0.0.0/0` peer by installing fwmark default-routing
at preferences 32764 and 32765, which captures **Dom0's** traffic rather than
the clone's, on a host you are probably logged into. `sandboxd` installs the
only route this needs, in a per-VLAN table; wg-quick must install none.

Related: *An empty `FORWARD` chain read as proof a rule was rejected*. Both are
a rule set that inspects correctly while the packet dies somewhere the rules do
not describe.

### Dom0's own ICMP errors appear on the tunnel instead of reaching the clone

**Symptom.** In the same capture as above, ICMP errors addressed to the clone
are seen leaving on `wg0` — `172.16.1.1 > 172.16.1.2` — although `172.16.1.2` is
directly connected on `xenbr1.1` and the tunnel is nowhere on that path. The
clone never receives them, so it retries on a fixed cadence instead of failing.

**Cause.** The policy rule selected on source network alone:

```text
1001:	from 172.16.1.0/24 lookup 1001
```

**The VLAN gateway address is inside the subnet it serves.** `172.16.1.1` is in
`172.16.1.0/24`, so the rule matches packets Dom0 *originates* from the gateway
as well as packets it forwards *from* the clone, and table 1001 holds one route:
`default dev wg0`.

`icmp_send` performs an ordinary output route lookup, and `l3mdev_master_ifindex`
returns 0 for an interface that is not in a VRF, so nothing pins the error to the
interface it was provoked on. It goes wherever the rules say — into the tunnel.

**Fix.** Fixed in `sandboxd/egress.py` on 2026-09-03: the rule carries
`iif <clone interface>`, which forwarded traffic satisfies and locally-generated
traffic cannot. Confirm on any host in one command:

```sh
ip route get 172.16.1.2 from 172.16.1.1    # expect: dev xenbr1.1, NOT wg0
```

**Do not fix it by renumbering the gateway out of the subnet.** The clone needs
a gateway inside its own /24 to have a default route at all; the containment
comes from the selector, not from the address plan.

### `module 'OpenSSL.crypto' has no attribute 'X509Extension'`

**Symptom.** FakeNet logs one line and exits before binding anything:

```
09/01/26 08:26:46 AM [           FakeNet]  module 'OpenSSL.crypto' has no attribute 'X509Extension'
```

Preceded by `Error starting ProxyListener listener on port 38926:`, and nothing
in it names pip, a package or a version.

**Cause.** **pyOpenSSL 26.2.0 (2026-05-04) removed
`OpenSSL.crypto.X509Extension`**, along with `X509.add_extension` and
`get_extensions`. They had been deprecated since 23.3.0. FakeNet's
`listeners/ssl_utils` builds the MITM certificate its proxy presents out of
exactly those calls.

It is fatal rather than a degraded-TLS problem because `ProxyListener.start()`
constructs the SSL wrapper for TCP unconditionally, whether or not any sample
ever speaks TLS — and the proxy is the first listener, so nothing else gets as
far as binding.

Upstream's `setup.py` leaves `pyopenssl` unpinned, so a fresh install today
picks up a version that cannot work. 26.x has also deprecated `PKey.generate_key`,
`dump_privatekey`, `X509.sign`, `X509Name` and every mutable method on `X509` —
which is most of the rest of what `ssl_utils` does.

**Fix.** Install from `automation/fakenet-requirements.txt`, which pins
`pyopenssl<26.2`, and install FakeNet itself with `--no-deps` so its own
unpinned list cannot override it. Check with
`/opt/fakenet-ng/bin/pip show pyopenssl` rather than by reading the file.

**The pin is a countdown, not a repair.** The real fix is upstream moving to
`cryptography.x509.CertificateBuilder`. Rewriting certificate generation here
would be a large patch in a security-relevant path to avoid a version
constraint, which is the wrong trade for a lab responder minting throwaway
certificates — but re-check it before moving off v3.5.

### FakeNet exited with `Error starting DNSListener on port 53`

**Symptom.** FakeNet starts, reports one listener failing to bind, and exits 1,
taking every other listener with it.

**Cause.** **`systemd-resolved` already holds port 53 on this host** — its stub
on `127.0.0.53` and `127.0.0.54`, which `ss -lunp` shows. FakeNet's DNS
listener binds `0.0.0.0` and its UDP server sets no `SO_REUSEADDR`, so the
wildcard bind collides with the specific one. Any listener that raises during
start is fatal to the process (`sys.exit(1)`), so one port conflict looks like
FakeNet being broken.

**Fix, applied 2026-09-01.** FakeNet's DNS listener moved to **5300**:
`config.FAKENET_DNS_PORT`, `[DNS Server] Port` in `automation/fakenet.ini`, and
the `fakenet_udp` DROP list in `network-setup.sh`, which must agree —
`sandboxd/tests/test_egress.py` fails when they drift.

Nothing in the guest sees the number. The redirect still **matches** the
clone's `--dport 53` and only rewrites the target, so no preconfig script and
no guest resolver setting changes.

Keep any replacement **below 32768**, outside `ip_local_port_range`. A port
inside it can be held by one of Dom0's own outbound connections at the moment
FakeNet starts, which turns this same fatal bind failure into an intermittent
one. FakeNet's proxy port, 38926, is inside that range — inherited from
upstream and not yet observed to collide, but it is the first thing to check if
`[Errno 98]` ever names 38926 instead.

**Do not disable `systemd-resolved` to free the port.** It is Dom0's resolver;
stopping it to serve a guest breaks name resolution for the hypervisor,
`sandboxd`, and every `git pull` and `apt-get` used to maintain the lab.

### `bash: !xenbr0: event not found`

**Symptom.** An `iptables` rule using a negated interface fails in an
interactive shell.

**Cause.** **Bash history expansion** consuming the `!` before `iptables` sees
it. An interactive-shell behaviour only.

**Fix.** `network-setup.sh` runs under `/bin/sh` (dash), which has no history
expansion, so the production path is unaffected. To reproduce it by hand, go
through `sh -c` rather than typing it into bash — otherwise you are debugging
your shell, not the rule.

### `iptables -S` says a chain is "incompatible", and the chain is simply absent

**Symptom.** An error suggesting a tooling or backend mismatch.

**Cause.** On the nft backend, `iptables -S` reports **any nonexistent chain** as
"incompatible". "Chain absent" and "chain unreadable" produce the same text.

**Fix. This is a containment issue, not a cosmetic one** — *absent* means
isolation is entirely off, and a human reading the message as a tooling quirk
will proceed with no isolation at all. Use `nft list chain` as the readback that
distinguishes them. Owned by DRAFT-038.

*Related cosmetic note: `iptables -C` on the nft backend prints the matched rule
to **stdout**, and `2>/dev/null` only silences stderr — hence stray
`DRAKVUF_* all opt -- in * out *` lines in every provisioning transcript.*

### An analysis left evidence of itself inside the guest

**Symptom.** Scratch files, sockets or marker processes created for the
pipeline's own bookkeeping.

**Cause.** Designing cross-command state as a guest file — for example passing
an installed package name through `/data/local/tmp`.

**Fix.** Carry state in shell variables, derive it from a constant property of
the saved template, or configure it on Dom0. Anything left behind is an evasion
signal to live malware. Same reasoning renamed the injection anchor away from
`drakvuf-anchor` (issue #7) and rejected `monkey` for APK launch, because
`ActivityManager.isUserAMonkey()` reports it to the sample.

### Every Linux `sysret` record says `"Ret":"0x0"`

**Symptom.** In an Ubuntu trace with returns on, every sysret has `Ret`
`0x0` -- openat, socket, read, getpid alike (46,825 openat returns, all zero,
in the 2026-10-23 benchmark trace). Nothing fails; the values are simply
never anything else. Falco's file rules then see every open as fd 0.

**Cause.** The syscalls plugin hooks `do_syscall_64` (and
`do_int80_syscall_32`), which store the result in `pt_regs->ax` and return
`void` -- so `rax` where they return, which is what `Ret` printed, is not the
result. Both sysret modes, and upstream too: it came with the dispatcher hooks
in drakvuf `8dc7788`.

**Fix.** drakvuf `44b6a19` reads the result from `pt_regs->ax` for those two
dispatchers. **A trace from an older pin has sysret records with no
information in them**; re-run rather than reinterpret it.

### A 32-bit Linux sample has no syscall records

**Symptom.** A job whose sample is a 32-bit (i386) ELF, or any 32-bit process
in a Linux guest, has no `syscall` records for it, while the 64-bit processes
in the same trace have theirs. Nothing in drakvuf's output says why. Fixed
records carry `"Type":"x32"`, the plugin's name for them, although the ABI is
i386, not x32.

**Cause.** Three, each enough on its own. The plugin hooked only
`do_int80_syscall_32` for 32-bit syscalls, which the Ubuntu (5.15.0-198) and
Android (6.6.129) guest kernels do not have: `int $0x80` goes to
`int80_emulation` (`grep -c '"do_int80_syscall_32"' profiles/linux.json
profiles/android.json` prints `0` for both), and failing to place the hook
was a debug message only.
`sysenter` and `syscall` from 32-bit mode go to `do_fast_syscall_32`, which was
never hooked. And the numbers were looked up in a table in x86_64 order, so a
placed hook would have named i386 `write` (4) as `stat`. Upstream too: it came
with the dispatcher hooks in drakvuf `8dc7788`.

**Fix.** drakvuf `6f37d02` hooks `ia32_sys_call`, which both paths reach, and
numbers 32-bit syscalls by an i386 table. A kernel with neither 32-bit
dispatcher now makes drakvuf print `[SYSCALLS] No 32-bit syscall dispatcher
found, syscalls of 32-bit processes are not traced` on stderr. Working on Dom0
(operator, 2026-11-02). **A trace from an older pin has no 32-bit syscalls in
it**; re-run rather than conclude the sample made none.

### `unixsocketmon` was selected and wrote nothing

**Symptom.** A Linux job with `unixsocketmon` among its plugins has no
`unixsocketmon.log`, or an empty one, and no error anywhere. Its breakpoint
on `sock_sendmsg` is set and never hit (`--trap-stats` shows 0 hits).

**Cause.** Two, either enough on its own. The constructor looks up
`iov_iter.iov`, which Ubuntu 22.04's profile does not name (an anonymous
union), and returned before hooking -- reporting it only with `PRINT_DEBUG`,
which a release build drops. And `sock_sendmsg` is inlined into
`__sys_sendto`, `____sys_sendmsg` and `sock_write_iter` on 5.15, so even a
hook on the exported copy sees no send.

**Fix.** drakvuf `bfab6ba` hooks `security_socket_sendmsg` and finds the
iterator from the members around it, and says on stderr when the profile
lacks something; `e58c13a` adds both ends of the socket and connects. Every
trace before `bfab6ba` has no unixsocketmon data, whatever the job's plugins
said.

### `split_drakvuf_log` warns of thousands of unparsable `syscall` lines

**Symptom.** `Failed to parse 9285 lines generated by syscall`, and
`parse_errors.log` full of `readlink` records.

**Cause.** The syscalls plugin prints `readlink`'s output buffer at syscall
entry, before the kernel has written it, so the value is whatever bytes were
there -- not UTF-8, so not JSON. **Not yet fixed in the plugin.** The split
that logged this has not run since 2026-11-10 and was deleted on 2026-12-27;
such a line is mended where it is read (`drakvuf_records.read_record`), and
nothing reads readlink's buffer.

### A process run from `/dev/shm` shows `proc_exepath=/falco-true`

**Symptom.** procmon's `ImagePathName` for a binary on a tmpfs is relative to
that mount (`/falco-true` for `/dev/shm/falco-true`).

**Cause.** procmon builds the path from the dentry up to the mount's root,
not the filesystem root. **Not yet fixed.** Falco's "Execution from /dev/shm"
still fires, on `proc.exe` (argv[0]), which is the full path.

### Falco rules show as "undetermined" instead of matching or not

**Symptom.** `falco.coverage` in `cape_results.json` counts a rule as
undetermined, with the fields it lacked.

**Cause.** The trace could not answer the rule, which is not the same as the
behaviour not happening. The common ones: `fd.num`/`evt.res` -- the job ran
with `--disable-sysret`, or on a drakvuf pin before `44b6a19`; `proc.env` --
procmon ran without `--procmon-envs-list` (`sandboxd/data/procmon-envs.txt`)
and printed only `LD_PRELOAD`, `PWD` and `OLDPWD`; `proc.cmdline`/`proc.pname`
-- the process was running before the trace; `fd.sip`/`fd.l4proto` --
unixsocketmon did not run. docs/architecture/falco-rules.md has the full
table.

### A benign program scores Malicious

**Symptom.** `SteamSetup.exe`, a benign installer, scored **Malicious 8.0**
with 24 signatures (2026-11-12). Among them: a process created suspended,
written to and resumed; `indirect_syscall`; network signatures over hosts the
installer never contacted.

**Cause.** Three, and none is the sample. **sandboxd's own launch was scored
as the sample**: the injected `cmd.exe` creates the sample suspended, writes
its parameters and resumes it, which is what every process creation is and
what nine of the 24 signatures were about. **The guest's background traffic
was listed as the sample's** — next entry but one. And `indirect_syscall`
fired on a stale number — next entry.

**Fix.** The launch's `cmd.exe`, `conhost.exe` and `PING` are marked
`launcher` and feed no signature, summary or capa (`cape_plugin/launch.py`,
`behaviour.mark_launcher`; switch `skip_launcher`), and the wire's entries
that only other processes made are dropped (`network.background`). A replay
of the same trace scores 2.8 with 8 signatures.
`docs/architecture/sample-scope.md` §3 and §4. **Working tree, 2026-11-12:
not deployed, not run on Dom0** — a job on the deployment still scores the
launch.

**What is left is true.** `mountpoint_manager_access` and
`discover_registry_mount_points` fire on a real installer because it does
those things. A severity to tune, not a defect to fix.

### Every Windows job fires `indirect_syscall`

**Symptom.** `indirect_syscall` matches on every Windows job whose sample —
or any process in scope — has a GUI thread, benign ones included. The marked
calls are win32k syscalls whose `StubSyscall` names another service than the
one recorded.

**Cause.** The syscalls plugin compared the stub's service with
`KTHREAD.SystemCallNumber`. On a thread's **first win32k syscall** the kernel
converts it to a GUI thread before dispatching, and the callbacks and `Zw`
calls of that conversion overwrite the number. So the comparison was between
the stub and a later, unrelated syscall. The fork's own code, not upstream's:
it came with the syscall-origin work (`b02e11d0`).

**Fix.** Two, either enough for a new job. In the DRAKVUF fork, `StubSyscall`
is compared with the service the kernel is dispatching — every entry of the
routine, since the linker folds identical routines into one
(`syscalls/origin.h`, `other_service`). In post-processing,
`cape_plugin/syscall_origin.py` checks `StubSyscall` against the record's own
`Syscall` and `Module` before believing it, which also quiets **traces
recorded by the old binary**. **Both in the working tree, 2026-11-12; neither
deployed.** The same guard reads `"(null)"` as the empty module name older
binaries meant by it.

### `network` lists Edge and svchost traffic as the sample's

**Symptom.** A job whose sample made no connection lists hosts, DNS queries
and HTTP requests — 18 hosts and 11 HTTP requests in each of three Windows
jobs of 2026-11-12, none a sample process's. Network signatures fire on them.

**Cause.** `capture.pcap` is the clone's whole interface, and the pcap-derived
sections were not cut to the sample: a browser's, an updater's and the
resolver's own traffic are on the same wire. A second, smaller one: a
kernel-side send is recorded with whatever process was current, so NetBIOS
from System carried a console host's PID.

**Fix.** `cape_plugin/modules.py`, `Network._drop_background`: an entry whose
peer or name socketmon/unixsocketmon attribute **only** to processes outside
the sample is dropped, and counted in `network.background`; `_owner` takes
socketmon's `OwnerPID` where there is one. **What no plugin attributed stays**
— so a job without socketmon still lists everything, and that is not this
bug. Working tree, 2026-11-12, not deployed. The capture itself is unchanged:
it is the whole guest's, and so is the TLS key file.

### Screenshots stop in the middle of a job: "the console closed the connection"

**Symptom.** `screenshots.json` is `partial`, "N of M ticks have no frame", and every
missed one has that reason. The frames before it are good.

**Cause.** Someone opened the clone's VNC port with `remote-viewer`. It asks for the
display for itself, and QEMU then turns away every other client, sandboxd's
screenshots included, until it leaves. Five jobs on Dom0 on 2026-12-26 stopped this
way while the operator watched them; it was not reproduced apart from that.

**Fix.** Do not open the port directly during a job whose screenshots matter.

### An Ubuntu sample with a window shows none: "cannot open display"

**Symptom.** A GTK or X11 sample ends at once with `cannot open display:` or
`unable to open display ''`, and the screenshots show an unchanged desktop.

**Cause.** The sample is a child of PID 1, which has no `DISPLAY`, and root was
started with PID 1's environment until 2026-12-26. Being PID 1's child does not
prevent a window; not knowing the display does.

**Fix.** In the code since that day, for root and for the user
(`docs/architecture/analysis-pipeline.md`, "Whose rights the sample starts with").
Where it is back, the desktop's user has no running `systemd --user` in the saved
state, or it did not answer in five seconds.

### Every screenshot of an Ubuntu job is black, 640x480

**Symptom.** Jobs complete, and every picture of the screen is black and 640x480
instead of the desktop. Moving the mouse over VNC brings a locked desktop back.

**Cause.** The template was saved with its screen blanked. GNOME blanks and locks
it after five minutes without input, and a template is left to age for longer
than that before `xl save`; the saved state then carries the blank screen into
every clone (2026-12-26, a template of that day that was not kept).

**Fix.** Look at the template's screen over VNC right before the save, and move
the mouse until the desktop is there. To change something small in a good
template, restore its saved state on a snapshot of its disk and change it there,
rather than booting a new one: `verify-launch-command-and-zip.md`, part A2.

### The sample did almost nothing in the trace window

**Symptom.** A Windows job completes, the sample is in the process tree, and
its calls cover a few seconds or one tight loop. Three jobs of 2026-11-12: the
samples started **37, 45 and 63 s** into 120–180 s traces; an installer past
its UAC prompt was left 8.5 s; a RAT's whole window was key derivation.

**Cause.** Three, compounding.

1. **The sample starts late.** Not the missing-first-seconds entry above —
   the launch delay works, and is the problem: a guest having ~1,350 usermode
   hooks placed is slow at everything, so the injected shell took tens of
   seconds to start a five-second wait, and `-t` was already counting.
2. **Hot hooks.** apimon wrote 0.66–2.0 M events a job and six trivial hooks
   were 61–81 % of them — `RtlAllocateHeap`, `TlsGetValue` and the like, two
   traps a call, on calls nothing reads.
3. **Key-derivation loops.** Nine hooked crypto calls per round of a hash
   loop, each with a return trap.

A fourth that is not ours: **UAC costs about a minute** on any sample needing
elevation. Not fixed — a golden-image setting.

**Fix.** One per cause, all `docs/architecture/sample-scope.md`: the analysis
clock counts from the sample's start on Windows (§5; `guests.LAUNCH_SLACK`,
`stages.Analysis._await_trace`); hooks nothing reads are removed (§2; first
batch committed in `3857c8b`); the hash-loop hooks are `no-retval`. **The
clock and the second batch are in the working tree, 2026-11-12, and nothing
has run on Dom0** — in particular nobody has measured that the guest is
faster with the shorter list. Do not raise `LAUNCH_DELAY` for this.

If a job's notes say `the sample was not seen to start`, the clock found no
procmon `NtCreateUserProcess` record naming the sample and the trace ran to
its ceiling: a failed launch, a job without `procmon`, or a marker that does
not match this DRAKVUF's output.

### The sample's process was never dumped

**Symptom.** A job with `procdump2` has dumps of processes that exited and
none of the one that matters: the RAT still running at the end, a bot's
workers. In the three Windows jobs of 2026-11-12 there is **no finish-time
dump at all** — no record, no file — only `TerminateProcess` dumps.

**Cause.** Two, and only the first is understood. DRAKVUF dumps the
*injected* process at finish; on Windows that is the launch's `cmd.exe`, and
on Linux a bot's workers outlive the injected process, so the process worth a
dump was never asked for. **And the injected process was not dumped either**,
which the first cause does not explain: whether finish-time dumps complete
inside `--wait-stop-plugins` (30 s) is unknown.

**Fix.** For the first: `--procdump-new-processes-on-finish` is passed with
`procdump2` on every guest (`guests.argv_trace`), and the fork's Linux
procdump2 dumps at finish as Windows does. Working tree, 2026-11-12, not
deployed. **For the second there is no fix, because there is no diagnosis** —
it is the first box of `docs/checklists/windows.md`, "To confirm on Dom0: the
sample-scope work". If it fails, the new flag changes nothing.

### The sample injected into a process and the report has nothing of what that process did

**Symptom.** A sample puts code into `explorer.exe`, a service host or a
daemon; the payload runs there (a file it leaves, a connection it makes), and
the report shows the sample's own calls only. `trace_split.followed` does not
name the target.

**Cause.** A process outside the sample's tree is the sample's only from a
transfer the trace can name (`sample-scope.md` §4.2). Until 2026-12-27 these
were not named, each seen on a clone that day with a harmless injector
(runbook 21):

- Windows: a thread made to run through a handle the trace never saw opened —
  `NtGetNextThread`'s, a duplicate, an inherited one. A process handle of that
  kind was at least listed in `transfers_unresolved`; a thread's was dropped
  without a word;
- Windows: code written into the target and run by something of the target's
  own — a thread pool's queue (PoolParty), a callback — with no thread
  created, no APC, no context set;
- Windows: a DLL the sample wrote, loaded by the target (`SetWindowsHookEx`),
  and a program it wrote, started by a broker from a task's XML;
- Linux: memory written with `PTRACE_POKETEXT`/`POKEDATA`,
  `process_vm_writev` or `/proc/<pid>/mem`, a thread named in place of its
  process, a library the sample wrote that a daemon maps
  (`/etc/ld.so.preload`).

**Fix.** The rules of 2026-12-27, which need the engine of that day for the
first and the last two Linux ones (`TargetPID`/`TargetTID` on a system
service's record, ptracemon's `TargetTID`, filetracer's `mmap`). Read, in this
order: `trace_split.followed` (`how` says by what), then
`trace_split.transfers_unresolved` (a call whose target nothing names: on a
trace of an older engine every thread handle from `NtGetNextThread` is here),
then `trace_split.remote_writes` (memory written that nothing made
executable: data as far as the trace says, not followed), and `incomplete`,
which has a line for each of the last two. What is still not followed is in
`sample-scope.md` §8.

### A Linux program that was refused everything "took over" a daemon, or scores Malicious for reading memory

**Symptom.** A program running as an ordinary user calls
`ptrace(PTRACE_SETREGS)` on a root daemon without attaching, and opens
`/proc/<pid>/mem` of it. The kernel refuses both (`ESRCH`, `EACCES`). The
report follows the daemon as the sample's, and `linux_process_memory_read`
(severity 3, "credential dumping") scores the job 7.0, Malicious. On a clone,
2026-12-27: `linj-denied` as uid 65534, marker
`denied-uid-65534-open-13-setregs-3-poke-3-writev-1`.

**Cause.** ptracemon's record of a ptrace call, and filetracer's of an open,
are of the call being **made**; what it returned is in the syscalls plugin's
record of the same call, which comes later in the log. `trace_split` and the
signature read the first and never the second.

**Fix.** Both wait for the return (`trace_split._LinuxEvidence._ptraced`,
`_returns`; `drakvuf_utils.PtraceCalls` for the signatures): a refused
call is nothing, and one whose return the trace does not have counts as made.
The same job after the change: nothing followed, 2.3, Clean. **A new signature
that reads ptracemon or filetracer has to do the same** — `ok(call)` on the
record of the entry says nothing.

**The same mistake, three more times, found by review before any run**
(2026-12-27, each with a test in `test_follow_injection.py`):

- *Every process that maps libc is the sample's.* The sample opens
  `libc.so.6` for writing and is refused (`EACCES`); the file rule took the
  record of the open for a write. Writes, opens and renames of a file now
  count by their own return.
- *Every `svchost.exe` started after the sample ran is the sample's.*
  Windows: `WriteFile` on a handle of `svchost.exe` that is open for reading.
  filetracer's `NtWriteFile` record is printed as the call comes in and has
  **no status at all**. A write is now known by the `NtCreateFile` /
  `NtOpenFile` that allowed it, which has one.
- *A daemon is followed after `stat("/proc/<pid>/mem")`.* A record that names
  the memory file was read as its descriptor being used, which is what shows
  that an open was let. `stat`, `truncate` and `creat` carry the name the
  caller gave; only a record of a descriptor counts. **Which those are is told
  by the call, not by `FileHandle`**: the engine prints that field for every
  descriptor but 0 (`filetracer/linux.cpp`), so "only a record with
  `FileHandle`", the first form of this fix, lost a memory file opened by
  another name as descriptor 0 and written through it (second review; on a
  clone, `l8-fd0`).
- *libc is "written" through a descriptor that allows no write.*
  `open(x, O_PATH | O_RDWR)` is let for anyone and gives a descriptor nothing
  can be read or written through. An open counts for writing by its access
  mode **and** without `O_PATH` (on a clone, `l8-opath`).

Of several opens of one memory file the first return was taken for all: an
open that failed before one that was let read as refused. Each open is paired
with its own return now, in the order the thread made them.

### A process the sample hijacked keeps its old name, and the shell it became is nowhere

**Symptom.** Linux. The sample sets the registers of a thread of a daemon and
the code it runs there execs `/bin/sh`. The report follows the daemon, shows
it exiting, and has neither the shell's command line nor what the shell did.
In the trace the daemon's last procmon record is a `do_exit`.

**Cause.** Two, one behind the other. The thread was not the process's first;
`execve` from such a thread ends all the others, the first among them, and the
caller goes on under the process's number. procmon matched the return of the
exec by the number the thread came in with, so **an exec by any thread but the
first left no record**. With that fixed the record came right after the first
thread's `do_exit`, which `process_tree.py` reads as the end of the process.

**Fix.** procmon matches by the process's number and prints `CallerTID` on
such an exec (`procmon/linux.cpp`); `parse_do_execveat_common` takes an exec
with `CallerTID` as the same process going on. On a clone the hijacked
`gsd-printer` is `sh`, `/bin/sh`, with its calls. Needs the engine of
2026-12-27; an older trace has no record to read.

### A new field of the engine is in every record and the rule that reads it never fires

**Symptom.** The synthetic tests of a rule pass, the engine prints the field
it reads, and on a real trace the rule does nothing. 2026-12-27, the first
private build: `"TargetExecutable":"false"` (98 records of a job) and
`"TargetExecutable":"null"` (60), where post-processing compares with the
number 1 and with `None`.

**Cause.** The values were printed as text, and the JSON formatter puts every
text in quotes (`fmt::Rstr`, `output_format/jsonfmt.h`): the word `null` came
out as the string `"null"`. The tests were written from what the record was
meant to be.

**Fix.** A number or JSON `null`: an optional `fmt::Nval`
(`syscalls/win.cpp`, `add_handle_target`); the second build prints
`"TargetExecutable":0` and `:null` in the same numbers. **Read a record of a
real trace before writing the test of a new field**, and write the test's
record from it.

### `ptrace(PTRACE_POKEDATA)` through `int 0x80` returns `EIO` whatever the address

**Symptom.** A 64-bit test program reaches ptrace through the 32-bit entry to
exercise ptracemon's compat hook; attach and detach return 0, the write -5.

**Cause.** The 32-bit entry takes 32-bit arguments: the address is cut to its
low half, where a 64-bit target has nothing mapped. Not a defect of the hook,
which records the call (and post-processing rightly follows nothing: the call
failed).

**Fix.** To see a compat write succeed, write something that has no address:
`PTRACE_PEEKUSER` then `PTRACE_POKEUSER` of the flags (offset 56 of the 32-bit
register block), putting back what was read. The peek's result pointer must be
below 4 GiB, which everything of a static non-PIE program is.

### `drakvuf exited 1` with `VMI_ERROR: Invalid id.`: the clone was gone before the trace began

**Symptom.** One Ubuntu job of 35 on 2026-12-27 (`l-got`, runbook 21) ended
after 21 s with the note `drakvuf exited 1; see trace.stderr`, an empty call
log and a teardown that was `dirty: destroy,lvremove`. `trace.stderr`:
`VMI_ERROR: Invalid id.` / `Failed to init LibVMI library.` `preconfig.log`
ends in `[INJECT] … METHOD:WriteFile STATUS:SUCCESS PID:1` and
`Process startup success`, 0.6 s before DRAKVUF was started.

**Cause.** `sandboxd.daemon` was started while the job ran. Its first act is a
sweep that destroys every clone (`sweep.py`), and the test runner's clone has
a clone's name. Dom0's records of that minute (UTC):

| Time | Record |
|---|---|
| 08:06:55.35 | `injector` reports the sample started (`preconfig.log`) |
| 08:06:56.04 | the daemon takes its lock (time and PID of `/run/lock/sandboxd.lock`) |
| 08:06:56.46 | the job's `tcpdump` ends, 27 ms after it began (`journalctl`) |
| 08:06:56.58 | the clone's network interfaces go: the domain is destroyed |
| 08:06:58 | `lvremove -f /dev/vg-root/ubuntu_sandbox-3-clone` (`/etc/lvm/archive`) |
| 08:06:59 | `drakvuf-tor@1` to `@3` are restarted, which only a daemon's start does to all of them |
| 08:07:01.46 | DRAKVUF finds no domain; the teardown then finds neither domain nor volume |

`gjob.py` asked whether a daemon ran when a job started, and not after. The
engine, the `injector` and the guest had no part in it. The other 53 Ubuntu
jobs of that day kept their clones.

**What pointed the wrong way.** The failure was read as the guest's, and the
teardown's own words were passed over: `dirty: destroy,lvremove` with no
volume left. A guest that dies takes its domain at most; a volume is removed
by somebody on Dom0.

**Fix.** `gjob.py` holds the daemon's lock for as long as a job runs, so the
daemon refuses to start. For another clone that is gone: `/etc/lvm/archive`
has the command and the second of every volume change, and `journalctl` the
rest.

### Thirteen signatures raise on every Windows program, the packers' among them

**Symptom.** `signature_failures` of every Windows report names the same
thirteen: `antianalysis_tls_section`, `packer_unknown_pe_section_name`, ten
`packer_*` and `static_pe_anomaly`. The section names on the report's static
tab are empty and there is never a PDB path. The job is `completed`.

**Cause.** `cape_plugin/static.py` defined `_text` twice. The first decodes a
name of a PE's header; the second, added on 2026-11-14 for the first lines of
a script, is `None` for bytes with a NUL, and took the first one's place.
Section names are padded with NULs, so all but those of eight characters were
`null`. `osversion`, which `static_pe_anomaly` indexes, was never written.
Beside it, two rules asked for names the packers do not use: `packer_upx` for
`.upx` (UPX writes `UPX0`) and `packer_aspack` for `aspack` (ASPack writes
`.aspack`), as upstream has them.

**Fix.** The second function has a name of its own, `osversion` is written, and
the two rules take both spellings (`test_pe_static.py`, with a test that no
module of `sandboxd` defines a function twice). **Read `signature_failures` of
an ordinary job after a change to what the signatures read**: nothing else
says that one stopped working.

### An `ssh` call that starts a background job on Dom0 does not return

**Symptom.** `ssh dom0 'cd /dir && setsid nohup job > log 2>&1 < /dev/null &
echo started'` prints `started` and then hangs until the job ends or the
caller's timeout kills it. The job did start; a second start "because the
first failed" shares its clones' names.

**Cause.** `&` binds looser than `&&`: the shell puts the whole list
`cd /dir && setsid nohup job …` into the background as a subshell, and the
redirections belong to `job` alone. The subshell keeps ssh's stdout open for
as long as the job runs. Measured 2026-12-27 with `sleep 12` for the job: 12 s
with `cd /dir && job &`, 2 s with `cd /dir; job &`, 1 s with
`{ cd /dir && job; } > log 2>&1 < /dev/null &`.

**Fix.** `cd` as its own command, or the list in braces with the redirections
on the braces. Take a lock in the job's script either way.

### A sample named after a system service is followed nowhere

**Symptom.** A Windows sample called `NtCreateSection.exe` (or
`NtWriteVirtualMemory.exe`) injects into explorer.exe and
`trace_split.followed` is empty; the same program under another name is
followed. Found by review, 2026-12-27, before any run.

**Cause.** `_WindowsEvidence.wants` chose the records to read with
`name in line` over the whole line, and every record of a process carries its
image's name. The line matched the test for the quiet services and was thrown
away with them.

**Fix.** The record's own `"Method"` is compared (`_METHOD`). **A fast test on
the raw line may only let more records through to the parser, never fewer**:
text the sample chooses is in every one of its records.

### A library the sample wrote is followed and no signature names it

**Symptom.** `trace_split.followed` has `cron loaded a library it wrote (…)`
and `injection_library_loaded_by_other_process` did not fire; or it fired for
a program a daemon *started*. Found by review, 2026-12-27.

**Cause.** The signature read the sentence in `how` with a pattern. The file's
name is in that sentence and is the sample's to choose: a line feed in a
directory's name ended the match, and a file named
`a loaded a library it wrote (b` made a started program look like a load.

**Fix.** `follow_transfers` gives such an entry the fields `library` and
`loaded_by`, and the signature reads those. **`how` is for a person.**
Anything a rule or the platform decides on gets a field of its own.

### The report lists a write into process 0

**Symptom.** `trace_split.remote_writes` has `{"pid": 6636, "target_pid": 0,
"call": "NtWriteVirtualMemory"}`. On a clone, 2026-12-27 (`w7-khandle`,
runbook 21 §9): the sample called `NtWriteVirtualMemory` with the shell's
process handle and bit 31 set, and the kernel refused it (`c0000008`).

**Cause.** Two plugins read the same handle. The syscalls plugin reads the
caller's own table and printed `"TargetPID":null`. memdump resolves it through
libdrakvuf, which takes a handle with bit 31 set for one of the kernel's own
and reads the System process's table: 0 here, and it can be a process the
caller has no handle to. `trace_split` filled the target the syscall's record
did not know with memdump's.

**Fix.** Where the call's record has the engine's reading, memdump's is not
asked, and a target of 0 is none (`_WindowsEvidence._memdump`): the call is in
`transfers_unresolved`. libdrakvuf's lookup, which memdump uses, refuses such
handles itself since 2026-12-29 (`drakvuf_get_obj_by_caller_handle`). The
syscalls plugin had the same lookup until the review of that day
found it by reading; this one was found by running a program made for the
other.

**`null` is the engine's answer, not a gap to fill.** The first form of this
fix asked "does the trace have the engine's readings at all"; the second, for
a day's half, "is bit 31 set" and otherwise fell back on procmon's record of
an older open and on memdump. Both let a refused call follow somebody: a
handle closed by `NtDuplicateObject` taking its source is still in procmon's
table, and memdump takes a thread's or a file's handle for a process. A
record that has `TargetPID` is now final, number or `null`; the engine prints
no field on a guest it cannot read handles of, and only such a record is
resolved the old way (`_named`). On clones: `w9-stale`, `w8-past`,
`w8-khandle`, runbook 21 §10.

**memdump's record comes after the call's own**, never before it: 236 of 236
on the clones' traces, 65 µs later, under another `EventUID`. The second form
of this fix joined the two the other way round. On a trace of an engine
without `TargetPID`, a write through a handle nothing saw opened then left its
memdump record waiting, the thread's next write took it for its own, and one
of the two was in no part of the report. The third review found it by looking
at the order in real traces, which a synthetic one had made up. An older
engine under new post-processing is what a half-done deployment is, so its
traces are tested too (`test_follow_injection.py`, "an older engine").

### The private test tree on Dom0 could write into the operator's checkout

**Symptom.** None seen: `d0_setup.sh` printed `operator's tree unchanged` in
every run. Found by review, 2026-12-27.

**Cause.** The private tree (`injection-tests/dom0/d0_setup.sh`) links the
large rule sets under `sandboxd/data/` instead of copying them, and unpacked
the changed files over it with `tar`. `tar` writes through a link to a
directory: a changed file under a linked one (`falco-rules-local/`) would have
replaced the operator's own, in the checkout the daemon runs from. The six
batches of that day changed nothing under a linked directory.

**Fix.** A directory the archive has files in is copied, not linked; the
script refuses an archive with a path that would land behind a link; and it
ends in `SETUP-FAILED` when the operator's `git status` differs afterwards.
Three more of the same review, same scripts:

- `push.sh` returned 0 when `d0_setup.sh` had failed (`… | tail` takes
  `tail`'s status), and lost a failed `git diff` inside `{ … } | sort`. It
  now returns 0 only after `SETUP-END`.
- A job without `:installed` ran the **installed** engine when the private
  build was missing, and its summary still said `engine new`: `gjob.py` puts
  the build's directory first on `PATH` and falls through. `d0_batch.sh` and
  `gjob.py` now refuse.
- The file `d0_cleanup.sh` knows the tests' directory by was written into
  whatever `REMOTE_STATE` named. With `REMOTE_STATE=/root` the cleanup would
  have removed `/root`. The directory is now made with its marker or refused
  (`common.sh remote_state`), and `REMOTE_STATE` may not be Dom0's checkout or
  a directory around it.

**The second review defeated four of those fixes** (same day; each shown in a
miniature of both hosts, none on Dom0):

- *`tar -tf` does not print names as they are.* A backslash, and outside
  UTF-8 every byte above 127, comes out escaped, so a directory named
  `règles` was looked for as `r\303\250gles`, linked instead of copied, and
  written through. And `git status --short` said ` M` before and after for a
  file that already had an edit of the operator's. The archive is now
  unpacked by itself first and read from the file system; a member that is a
  link is refused; every file is put in place by `cp -T`; and no file of the
  checkout may be newer than the run.
- *`… | grep -q . && failed` under `pipefail` does not fail on a long list.*
  `grep -q` leaves at its first line, the writer dies of `SIGPIPE`, and the
  pipe's status is not 0: three members outside `sandboxd/` were refused, 400
  were unpacked. No pipe decides anything there now.
- *One trailing slash was stripped, two were given.* `REMOTE_REPO=<checkout>//`
  left `<checkout>/` and the "inside or around" tests no longer matched. All
  of them go, in `common.sh` and again in `d0_cleanup.sh`.
- *`> eng/build.out` empties the file before the script takes its lock.* A
  second `eng_send.sh` during a build left the output of the first build
  empty, the archive of the second send, and an engine built from the first
  that ended in `ENG-BUILD-END`. The build now writes its own output once it
  holds the locks, records which archive it built (`eng/built.sum`), and
  `d0_batch.sh` runs it only while that archive is the one there; `push.sh`
  and `eng_send.sh` send nothing while a lock is held.
- A fifth field other than `installed` ran the private engine under that
  word's name; a relative `--drakvuf` named nothing once `gjob.py` had changed
  directory, and the installed engine ran; a batch after a failed push ran the
  tree of the push before it (`setup.ok`). All three refuse now.

**The third review found four more** (same day, in miniatures again; the
corrected scripts have not run on Dom0):

- *A push that breaks off while it copies leaves `setup.ok` in place.* It was
  taken away by `d0_setup.sh`, which such a push never reaches, and a batch
  then ran the tree of the push before. `push.sh` takes it away before it
  copies.
- *Two pushes, or two sends, at once.* The lock is free between a copy and the
  start of the script that uses it, so the first was told `SETUP-END` for the
  second's archive. Each now names the checksum of what it sent, and the
  script on Dom0 does nothing with another.
- *`find -newer` does not see a file that was overwritten with an old time*,
  and `cp -p`, `rsync -a` and `tar` all bring the source's. The last check of
  `d0_setup.sh` asks `-cnewer`, the time of the change itself.
- *`$(dirname "$f")` loses the line feeds a name ends in*, so the test for a
  link looked at a path that does not exist and `cp` wrote through the link
  of that name. `${f%/*}` does not.
- And in the build: a file put back as Dom0's checkout has it came with its
  old time, so ninja saw nothing to do and the engine kept the code of the
  send before. The copy is by content now, with the time of the copy.

### Summary has no files for a 32-bit ELF

**Symptom.** An i386 sample's Summary lists no files, `filetracer.log` has no
record with its PID — 0 against 245k opens in its syscall records, for the
bot of 2026-11-12 — nothing it wrote is extracted, and no memory is dumped
on its behalf. Its syscalls are there.

**Cause.** The same shape as "A 32-bit Linux sample has no syscall records",
one layer up. `6f37d02` taught the syscalls plugin the 32-bit dispatcher;
filetracer, fileextractor and memdump each hook the 64-bit one on their own
and never saw a 32-bit process.

**Fix.** In the fork, all three also hook the compat dispatcher and translate
its numbers and arguments (`plugins/helpers/linux_compat_syscall.h`).
**Uncommitted on top of `9722578`, 2026-11-12, never run against a guest.**
A trace from an older binary has no file records for 32-bit processes;
re-run rather than conclude the sample touched nothing.

### `renameat2`'s `newpath` reads `H=`

**Symptom.** A Linux syscall record's fourth argument is garbage:
`renameat2`'s `newpath` a two-character string, `mmap`'s flags and `openat`'s
mode values no caller passed. First seen in the 2026-10-23 benchmark trace
and worked around then — `sandboxd/postprocessing/falco/linux.py` prefers
filetracer's path for the same `EventUID` and says why.

**Cause.** The plugin read the fourth argument from `rcx`, where a function's
is. A syscall's is in `r10`: the `syscall` instruction puts its return address
in `rcx`. The first three and the last two were always right, which is why
it passed for a string-reading quirk.

**Fix.** The fork reads `r10` (`syscalls/linux.cpp`). Uncommitted on top of
`9722578`, 2026-11-12, never run against a guest. **Every Linux trace before
it has a wrong fourth argument on every x86-64 syscall that takes one**;
Falco's workaround stays, and covers paths only.

### `capa_summary` is `{}` on a large job

**Symptom.** A job with a busy sample has an empty `capa_summary`, which
reads as "no capabilities". The i386 bot of 2026-11-12: 1.43 M calls in the
sample's processes, capa at 3.66 GiB after nine CPU-minutes, not finished —
over the postprocessing child's limit (`SANDBOXD_POSTPROCESS_MAX_MIB`, 3072).

**Cause.** Two. capa was fed every call, and a bot's scan loop is the same
few calls a million times (300,189 `stat`, 150,792 `getpgid`). And the
failure was silent: `{}` is what capa returns for nothing found, for a
refused report and for a `MemoryError` alike.

**Fix.** `cape_plugin/capa_integration.py`: at most `REPEAT_CAP` (64)
identical calls of one thread are fed and the rest counted — the largest
`count()` any rule in `sandboxd/data/capa-rules` asks for is 48, and
consecutive repeats are deliberately not folded into one. And
`statistics.capa` says `completed`, the `error` when not, and `calls_seen`
against `calls_fed`. **Read that key before reading an empty summary.** Since
2026-12-29 a pass that failed or was ended for its time is in the report's
`incomplete` as well.
Working tree, 2026-11-12; that capa then fits under the limit on Dom0 is on
`docs/checklists/ubuntu.md`, not yet shown.

### `pe_entrypoint_outside_sections` on every PE

**Symptom.** The signature — "the PE entry point falls outside all declared
sections" — matches on every PE sample, benign ones included.

**Cause.** `cape_plugin/static.py` reported `entrypoint` as a virtual address,
image base added. The sections' addresses beside it are RVAs, as CAPE's own
`entrypoint` is, and the signature compares the two.

**Fix.** `entrypoint` is the RVA. Working tree, 2026-11-12, not deployed. A
`cape_results.json` written before it has the VA; subtract `imagebase`
rather than trust the signature.

---

### "Run again with unpacked code hooked" answers 500; the API's journal says `CopyObject operation: Forbidden`

**Symptom.** `POST /api/v1/jobs/<id>/second-run` returns 500, and
`journalctl -u sandbox-api` shows `botocore.exceptions.ClientError: An error
occurred (403) when calling the CopyObject operation: Forbidden` from
`objects.copy` (2026-11-15).

**Cause.** The route copied the first job's sample to the new job's key inside
the store. The store's front, `platform/garage/objects.conf`, answers 403 to
every request carrying `x-amz-copy-source`, by design (DECISION A2): a copy
reads one key and writes another in a single request, which the API's key is
not to be able to do. The test store has no front, so the platform suite passed.

**Fix.** Nothing is copied: the second job records the first job's object in
`jobs.sample_key` (migration 0016), and admission and the claim read the sample
from there. `platform/tests/test_second_pass.py` fails if platform code names
`copy_object` again. Do not loosen `objects.conf` for it.

# The object store — Garage

**The deployment has run Garage since 2026-10-02.** Every symptom below was met
while rehearsing the migration (`migrate-object-store-to-garage.md`) in the
development container on 2026-10-02/04, and is filed here
because the next person to run `platform/garage/provision.sh` or
`scripts/dev-services.sh OBJECT_STORE=garage` will meet them too.

### `garage key create` ran twice and now two keys have the same name

**Symptom.** `garage key list` shows two entries with the same `Name`, and
`garage key info <name>` refuses with
`InvalidRequest (400): Bad request: 2 matching keys`. Nothing says which id the
application is using.

**Cause. `key create` does not converge** — it mints a new key every time,
name collisions included. Running a provisioning step twice is enough.

**Fix.** Decide which id is live by reading the consumer, not the store:
`grep '^S3_ACCESS_KEY=' /etc/sandbox_platform/api.env`. Delete the other:

```bash
garage -c /etc/garage.toml key list
garage -c /etc/garage.toml key delete <the unused id> --yes
```

`platform/garage/provision.sh` counts keys by name and refuses at two or more
rather than guessing, so this cannot be reached through it.

### `garage bucket info` or `key info` exits 1 and the thing does exist

**Symptom.** A shell `if` built on `garage bucket info X` takes the wrong
branch.

**Cause.** Both commands exit 1 for *absent* **and** for *ambiguous*
(`2 matching keys`), so the status alone does not distinguish "create it" from
"stop and ask a human". They also print `Error: ... (404)` to stdout, which a
pipeline can swallow.

**Fix.** Use `bucket info` as an existence test (one meaning), and parse
`garage key list` for keys — never `key info`.

### `nginx -t` fails with `Address already in use` and the config is fine

**Symptom.** Validating the object store's front before the cutover:

```
nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
nginx: [emerg] bind() to 192.168.1.10:9000 failed (98: Address already in use)
nginx: configuration file /etc/nginx/nginx.conf test failed
```

**Cause. `nginx -t` binds every `listen` directive** — it is not a
syntax-only check. MinIO still holds port 9000 until the cutover.

**Fix.** Read the first line: `syntax is ok` means the file parsed, including
the `map`, `log_format` and `upstream` blocks that only work because Debian
includes `conf.d/` inside `http {}`. A bind error is the only error to accept
there, and `nginx -t` must come back fully clean after MinIO stops.

### Every upload is refused with `403`, the browser's and Dom0's

**Symptom.** Submitting says the store refused the upload, jobs fail while they
collect, and `/var/log/nginx/objects.log` has `403 POST /analysis` for each.
Downloads work. The body is nginx's HTML page, with no `<Code>`.

**Cause.** nginx did not take the ticket in the upload's URL
(`platform/garage/README.md`, "A form needs a ticket"). Either the API and
`/etc/nginx/conf.d/objects.conf` are from different sides of 2026-12-30, or
`S3_SECRET_KEY` changed and `/etc/nginx/upload-ticket.conf` was not made again.

**Fix.** `make web_sandbox` on Dom0 puts both right. For the key alone, the
command is in that section of the README.

### The store refuses a presigned URL with `400`, not `403`

**Symptom.** An expired download, a tampered POST policy, or an
over-range upload is refused with `400 InvalidRequest` where MinIO answered
`403` or `EntityTooLarge`. A test asserting the old shape fails while the
control plainly works.

**Cause.** Garage classifies these as malformed rather than unauthorised:
`Date is too old`, `Key 'key' has value not allowed in policy`,
`File size does not match policy`.

**Fix.** Assert the property, not the vendor's string —
`platform/tests/test_objects.py` says so at the top, and the four assertions
that were MinIO-shaped now accept both. `sandboxd` never cared: it treats
every 4xx as a permanent refusal.

### A wrong `S3_REGION` seems not to matter

**Symptom.** `head_object` with the wrong region fails, `get_object` with the
same wrong region succeeds, and a presigned URL fails with
`400 AuthorizationHeaderMalformed`.

**Cause. botocore is hiding it.** Garage returns the correct region in its
error body; botocore reads that hint and silently re-signs, so any call with a
response body appears to work. A HEAD has no body to read and a presigned URL
has nobody to retry it.

**Fix.** Treat the presigned failure as authoritative — it is also the
real-world one, since every URL the platform issues is presigned. `s3_region`
in `/etc/garage.toml` must equal `S3_REGION` in `api.env`;
`platform/garage/provision.sh` compares them before it creates anything.

### A setting in `garage.toml` has no effect and nothing complains

**Symptom.** A configuration key is present, spelled slightly wrong, and
silently inert.

**Cause.** Garage ignores unknown configuration keys. Probed 2026-10-03 with
`tls_cert_file`/`tls_key_file` under `[s3_api]`: accepted without comment, and
no TLS. There is no `nginx -t` equivalent for the config file.

**Fix.** Check the value took effect rather than that it was accepted —
`garage -c … status`, `bucket info`, or the behaviour itself. And Garage has no
TLS listener at all: the API binds a plain `TcpListener`, which is why nginx is
in front of it.

### `/health` returns 503 on a store that just started

**Symptom.** `curl http://127.0.0.1:3903/health` → 503, and every write is
refused.

**Cause.** No layout has been applied, so the node holds no data role and
cannot serve. `garage status` shows `NO ROLE ASSIGNED`.

**Fix.**

```bash
node="$(garage -c /etc/garage.toml node id -q | cut -d@ -f1)"
garage -c /etc/garage.toml layout assign -z lab -c 200G "$node"
garage -c /etc/garage.toml layout apply --version 1
```

503-until-layout is why this endpoint replaced `/minio/health/live`: it is a
readiness probe rather than a liveness ping.

### `mc` does nothing useful against Garage

**Symptom.** `mc admin ...` fails against the new store; the three
service-account policy tests skip.

**Cause.** `mc admin` is MinIO's admin plane and Garage has none. Ordinary S3
verbs work; the admin ones do not exist.

**Fix.** The `garage` CLI replaces them for provisioning, and the capabilities
`api-policy.json` withheld are asserted against the TLS front instead —
`platform/tests/test_object_front.py` and `platform/garage/conformance.py`.
Neither needs `mc`.

### The browser upload fails only in the development container

**Symptom.** `test_ui_browser.py`'s two upload tests fail with *"It is on a
different origin to this page, so the browser blocked the upload"*, against a
store that works for every other test.

**Cause.** The page is served from a random localhost port and the upload goes
to another, so it is cross-origin — and Garage has no default CORS rule where
MinIO's own default is `*`.

**Fix.** `scripts/dev-services.sh` sets `AllowedOrigins: ["*"]` on the dev
bucket, and CI does the same. **The deployment must never have it**: there the
upload is same-origin by routing, and `platform/garage/provision.sh` refuses
`*` outright.

### An object's ETag changed after a store migration

**Symptom.** `jobs.sample_etag` no longer matches, or a copied object's ETag
has lost a `-4`-style suffix.

**Cause.** The suffix form is a digest of the original part digests, and part
boundaries are not recoverable — so an object MinIO stored multipart cannot
keep its ETag through a single-part copy. Measured over 3,300 objects: 3,297
identical, 3 changed, all of them large `results/` artifacts, and **no sample**
(a sample arrives by presigned POST, which is always one part).

**Fix.** Accept a changed ETag **only** where the source side had a `-N`
suffix and the sizes match; anything else is a bad copy. Artifact ETags are
recorded nowhere and compared by nothing. Do not verify a copy with
`rclone lsjson --hash`: it reports no hash at all for either store
(rclone 1.60.1), so it compares `null` to `null`.


---

# Reading the project record itself

### A fact from a runbook turned out to be superseded

**Symptom.** A value read from `docs/runbooks/01`–`10` that no longer describes
this host.

**Cause.** Those ten runbooks describe the **nested Proxmox lab**, erased
2026-08-28. They are correct as dated evidence and wrong as a description of
today. `10-tune-nested-cpu.md` goes further: its premise ("can L0 give Dom0 more
CPU?") no longer exists, so it is **closed, not pending**.

**Fix.** `docs/CURRENT-STATE.md` §2a lists every fact the migration invalidated
in one table. Read it before citing any deployment number from a runbook. Every
fact there carries the date it was last confirmed; over 30 days old is a hint to
re-confirm, not a fact to assert.

### A performance measurement did not reproduce

**Symptom.** Throughput figures from before 2026-08-28 disagreeing with what the
host does now.

**Cause.** Two independent reasons, and it is easy to blame the wrong one.
Dom0 stopped being nested **and** DRAKVUF changed: the rebuilt Dom0 runs
`v1.1-da982ab`, while every pre-migration measurement was taken on
`…+52df0bc8-1`. Different code, different machine, same day.

**Fix.** Treat pre-migration numbers as describing a different system. The
comparison that would have isolated nesting alone is permanently unavailable —
it needed a nested baseline measured after the bare-metal run, on a host that no
longer exists (`12-baremetal-trial.md`, Parts E–G, abandoned).

### An upstream DRAKVUF build passed a casual check and was the wrong binary

**Symptom.** `drakvuf --help` shows `--memdump-disable-*` flags, so the build
looks like it has memdump. Traces against Ubuntu or Android then degrade or
produce nothing, silently.

**Cause.** **Upstream's memdump is Windows-only.** Those flags map to
`VirtualFree`, `VirtualProtect`, `WriteProcessMemory`, `TerminateProcess`,
`CreateThread`, `SetThreadContext` — their presence in `--help` proves nothing
about Linux support. This lab builds `lfreijo/drakvuf` branch `memdump`, which
adds `memdump/linux.cpp`, `memdump/linux.h`, splits `memdump.cpp` into
`win.cpp`/`linux.cpp`, and adds `syscalls/linux.cpp`.

**This actually happened during the migration** — an upstream build passed a
`--help` check.

**Fix.** Check the **version string**, not the flag list:
`drakvuf --version`. And check out the **commit, not the branch head** —
`git reset --hard lfreijo/memdump` gives whatever that branch points at today,
and a different DRAKVUF silently invalidates every comparison.

Those four plugins — `syscalls`, `filetracer`, `fileextractor`, `memdump` — are
exactly the four in every trace command here.

### `libzstd found: NO` and the build succeeded anyway

**Symptom.** DRAKVUF builds cleanly; trace output is written differently than
expected.

**Cause.** `libzstd-dev` was not installed before configuring. Meson reports
`libzstd found: NO` and **carries on**.

**Fix.** Install it before `meson setup`. `check` and `cmake` missing are benign
by contrast — they gate tests only.

### A regenerated `profiles/linux.json` silently does not work

**Symptom.** A freshly generated Linux profile produces no usable introspection.

**Cause.** **`dwarf2json` is pinned to branch `linux_non_canonical_addr4`**, not
a default branch. Building it from `main` produces a tool that emits a profile
which is accepted and does not work.

**Fix.** Use that branch for any regeneration. LibVMI needs no separate rebuild —
`git diff main..memdump -- libvmi` is empty, so the fork does not move that
submodule.

### Reasoning from upstream capability tables gave the wrong answer

**Symptom.** Concluding a DRAKVUF plugin does not support Linux.

**Cause.** Upstream's `drakvuf_plugin_os_support` marks `fileextractor` and
`memdump` as `[VMI_OS_LINUX] = 0`. **This lab builds the `lfreijo/drakvuf`
`memdump` fork**, whose entire purpose is flipping those to 1.

**Fix.** Check the **deployed build's** own evidence — runbooks, `--help`
captures, real trace output — before accepting an upstream capability claim in
either direction. `docs/architecture/upstream-drakvuf.md` carries the read
matrix and the caveat that it was taken from the branch tip, not the pinned
commit.

### A containment claim was written up without being tested

**Symptom.** A runbook stating *"filtering has not stopped"* while filtering had
stopped completely — no rules, no chains, no VLAN interfaces.

**Cause.** Two reasoning errors, and the second is the one worth carrying:

- An error message (`chain ... is incompatible`) was read as a tooling quirk
  rather than tested. One command would have settled it —
  `iptables -S NO_SUCH_CHAIN_12345` returns the same text.
- *"Those commands ran against the deployed chains"* was inferred **from the
  order of messages in a conversation**, not from any timestamp.

**Fix.** Test the interpretation before writing it up, and never offer
reassurance about a security property from an absence of contrary signal. The
true answer here was *"containment is currently absent"*, and the write-up said
the opposite. It took the maintainer to catch it.

**The generalisable form:** verify that a control **exists and holds the
expected rules**, not that it is *readable*. Absence and unreadability produce
identical output here, and only one of them means the lab is unprotected.

### A measured constant was used directly as a resource guard

**Symptom.** A limit set to exactly the measured value.

**Cause.** Treating one measurement of one clone as a distribution.

**Fix.** Set the constant **above** the measurement and keep both numbers
visible in the comment — "measured X, set to Y for margin". The failure modes
are asymmetric: over-reserving costs idle RAM, under-reserving costs an
OOM-killed `xl restore` partway through an analysis. `DOMAIN_OVERHEAD_MIB` is
150 against a measured 112 (`sandboxd/resources.py:58`). A Windows clone's
overhead has never been observed.

### Baseline measured against throttled code

**Symptom.** A throttle baseline that reads impossibly low, or counting rules
that stay at zero when the traffic plainly happened. Nothing errors.

**Cause.** The checkout was updated to a commit that adds the throttles before
the unthrottled baseline was taken. `sandboxd` has no systemd unit and holds
its module in memory, so a `git pull` alone changes nothing — but the next
restart makes the throttles live, and a baseline measured afterwards is
calibrating limits against traffic those same limits already shaped.

**Fix.** Check what the clone's chain actually holds while a job is running:

```sh
iptables -S DRAKVUF_EGRESS_V<vlan>
```

Three rules — permit, return path, terminal DROP — is pre-throttle code and
the baseline is sound. Six means the throttles are live; put the two files back
to the pre-throttle commit (`git checkout <sha> -- sandboxd/egress.py
sandboxd/config.py`), restart, re-measure, then `git checkout HEAD --` the same
paths.

**Do not try to salvage a contaminated run by reasoning about it.** The
counting ladder sits in the parent chain and does see packets before the
per-VLAN throttles drop them, which sounds like it should be safe and is not:
TCP adapts to loss, so retransmits inflate some counts while backoff deflates
others.

`iptables -S | grep -c DRAKVUF_EGRESS_V` is the cheap form of the same check —
5 lines pre-throttle, 8 after — and it is why that assert exists in runbook 15
step 3.

### A capa rule that should obviously match produces nothing

**Symptom.** A sample plainly calls `OpenProcess` / `CreateRemoteThread` /
`GetTickCount`, `capa_summary` in `cape_results.json` has no matching rule, and
`trace.log.gz` has no apimon record of that API either. Nothing errored.

**Three separate causes, and they look identical from the outside.**

1. **The API is not in the hook list.** DRAKVUF reports only what it was asked
   to hook. Until 2026-09-27, 811 of the API names capa can match were not in
   `sandboxd/data/hooks.txt` at all. Check with
   `grep -c ',<Function>,' sandboxd/data/hooks.txt`, and regenerate per
   `docs/DEVELOPING.md` 6 if the `capa-rules` pin has moved.

2. **The hook names the wrong DLL, and failing to resolve is SILENT.**
   `libusermode/userhook.cpp:370` logs a failed symbol lookup through
   `PRINT_DEBUG`, which is compiled out of a release build — so a hook on a DLL
   that does not export the symbol produces no error, no warning and no data.
   This is not hypothetical: on Win11 23H2 kernel32 forwards a great many APIs
   into kernelbase, and **51 lines inherited from drakvuf-sandbox still say
   `kernel32.dll`** for functions this guest keeps in kernelbase.
   `scripts/gen-hook-lists.py --report` lists every one, checked against the
   symbol profiles in `profiles/`.

3. **The rule is a `.NET` or ordinal rule, which no call log can satisfy.**
   `Namespace::Method` features are managed calls in JIT'd code, and an ordinal
   (`ws2_32.#1`) can never match because capa's drakvuf extractor passes an
   empty module to `generate_symbols`. .NET is reached only by capa's static
   pass over dumped assemblies, which nothing here runs.

4. **The rule wants a `string:` and the argument was not normalised.** capa
   yields an argument value whole, so a DRAKVUF string reaches it as
   `0x7ffc1234:"Xen"` — `substring:` matches that, `string:` and
   `string: /regex/` do not. CAPE's parser reduces it to the text
   (`behaviour.py`, `unescape_drakvuf`); if a rule with a plain `string:` still will not fire, check the
   argument is actually typed as a string in the hook list, because an untyped
   one arrives as a number and becomes a `Number` feature instead.

5. **On Linux, the call is a glibc IFUNC.** `strcmp`, `strstr`, `memcmp`,
   `strncmp` and `strcasecmp` are `STT_GNU_IFUNC`; their symbol value is a
   resolver, so a hook on the name fires once at process start with no strings
   and never again. There is no name to hook instead — the implementations are
   not in `.dynsym`. Nothing in the hook list can fix this; it needs IFUNC
   support in `libdrakvuf/linux-exports.c`.

**What is NOT the cause:** a malformed hook-list line. That fails loudly and
early — `drakvuf_load_dll_hook_config` rethrows as `Invalid entry on line N`
(`userhook.cpp:1035`) and DRAKVUF does not start at all. If the trace ran, the
list parsed.

### `sandboxd` disappears after a long trace; `journalctl -k` says `Out of memory: Killed process … (python)`, and the platform had reaped the job half an hour earlier

**Seen 2026-11-02 on Dom0**, after a 20-minute trace (job `88b44209`, whose
results directory was 8.3 G). The daemon was gone, no `sandboxd` held
`/run/lock/sandboxd.lock`, and its own log said nothing. The kernel did:

```text
Nov 02 19:55:08 dom0 kernel: python invoked oom-killer: gfp_mask=0x140dca(GFP_HIGHUSER_MOVABLE|__GFP_COMP|__GFP_ZERO), order=0, oom_score_adj=0
Nov 02 19:55:09 dom0 kernel: Out of memory: Killed process 104044 (python) total-vm:15625468kB, anon-rss:7003280kB, file-rss:7296kB, shmem-rss:0kB, UID:0 pgtables:30168kB oom_score_adj:0
```

and the platform had already given up on the job, in `journalctl -u sandbox-api`:

```text
Nov 02 19:26:21 platform python[12287]: reaped 1 job(s) with expired leases: 88b44209-84a1-4ba9-b740-fb9ec0b36a2e
```

**Cause.** Postprocessing ran inside the daemon, and two of its passes hold
the whole in-scope trace in memory: capa builds one pydantic model per
syscall and API record of the sample's processes (1.7 KiB per line, measured
2026-09-18 on a 2.27 M-line Windows trace), and falco builds a list of every
in-scope record as a dict and sorts it by `EventUID`
(`sandboxd/postprocessing/falco/events.py`, `Trace._collect`). A 20-minute
trace has about seven times the lines of the 180 s runs those were sized on.
Dom0 has 7.9 GiB; the daemon reached 6.7 GiB resident and 15.6 GB of address
space, filled the 8 GiB of swap, and was the largest process when the kernel
chose.

**Why the lease lapsed first.** The heartbeat is a thread in the same
process. Once the host was swapping, the thread building the list was
faulting pages with the interpreter lock held, so the heartbeat thread ran
rarely enough that 120 s passed between beats; the platform reaped the job at
19:26 and the kill came at 19:55. A `lease_expired` on a job that was in
`collecting` is this, not a dead network.

**What changed, 2026-11-03.** The plugins run in a child process
(`sandboxd/postprocessing/child.py`) under `RLIMIT_DATA`
(`SANDBOXD_POSTPROCESS_MAX_MIB`, 3072 by default) and a wall-clock budget
(`timing.POSTPROCESS_BUDGET`). An overrun is now a `MemoryError` inside one
plugin: the next plugin runs, the manifest's `notes` name the one that failed
and what it raised, and the daemon keeps its clones and its heartbeats. (Until
2026-12-27 the error itself went to `report.json`, which nothing had written
since 2026-11-10, so the notes had the name alone.) The limit bounds the damage; it does not make
the pass succeed on a trace that needs more — that is the work on the passes
themselves (fewer fields kept per record, streaming instead of sorting).

**And since 2026-12-24** each signature has a time limit inside that budget
(`cape_plugin/deadline.py`), so that one that hangs on a string the sample
chose is itself missing from the report and not the report from the job. The
report says so: `error: TimeUp` in `statistics.signature_failures`, and a line
in `incomplete`.

**And since 2026-12-29 the engine has a limit of its own**
(`SANDBOXD_ENGINE_MAX_MIB`, 2048 by default, `RLIMIT_DATA` on every `drakvuf` and
`injector`): what DRAKVUF keeps of a guest is the sample's to make grow. Over it
DRAKVUF ends, the trace so far is the result, and `incomplete` and the manifest's
`notes` say `the trace (DRAKVUF ended … out of the memory one may have on this
host …)`. If a sample that does nothing unusual gets that, the limit is too low:
`grep VmData /proc/$(pgrep -xo drakvuf)/status` during a trace is what counts
against it.

**How to see it next time.** `journalctl -k --no-pager | grep -iE 'oom-kill|Killed process'`;
the daemon's high-water mark while it runs,
`for p in $(fuser /run/lock/sandboxd.lock 2>/dev/null); do grep -E '^VmHWM' /proc/$p/status; done`;
and the `postprocessing:` part of `notes` in the job's manifest, at the end of
the Artifacts tab.

**What is NOT the cause:** `SANDBOXD_TOTAL_MIB`. It sizes what Dom0 hands to
clones and has nothing to do with Dom0's own memory, so lowering it changes
nothing here — Dom0's own size is `dom0_mem` on the Xen command line
(CURRENT-STATE §1.2).
