# Developing: one change, from edit to deployed

The commands, in order, for taking a change through this repository yourself —
what to read first, what to run, what to commit, and what each of the two hosts
needs before the change is actually live.

**This is procedure, not facts.** Every version, address, VLAN, unit name and
capacity figure lives in `docs/CURRENT-STATE.md` and is deliberately not copied
here; a second place to read them is a second place for them to go stale. Where
this file names a value it is because the *procedure* turns on it, and it says
where the authoritative copy is.

`CONTRIBUTING.md` owns the lifecycle and the review gates — why they exist,
what each one is for. This is the short operational form of the same thing:
what you type.

---

## 0. Orient — three greps, not a reading pass

`docs/` is 51k lines. Do not read it linearly.

```bash
# DEV CONTAINER
grep -n "<topic>" docs/INDEX.md        # which document, and which heading
grep -n "<symptom>" docs/TROUBLESHOOTING.md   # has this already bitten someone?
```

Then, before asserting anything about the deployment, read
`docs/CURRENT-STATE.md` — §1 for what the lab is, §2 for the values that still
look correct in old runbooks and are not. A capability row older than 30 days
is a hint to re-confirm, not a fact to quote.

Three things decide how much of this applies to your change:

| Your change touches | Then |
|---|---|
| `sandboxd/` | Dom0 deploy. Read the Ubuntu implementation before editing anything shared — it is the evidenced path and must not change behaviour unless that is the request |
| `platform/` | DomU deploy, and possibly a migration |
| `docs/` only | No deploy, no security review gate — but the generators still have to be re-run |

---

## 1. Change the code

The rules that are not obvious from reading the tree:

- **Add a value to the per-OS table; never an OS branch to shared code.**
  A guest is a `TargetOs` member plus rows in `sandboxd/guests.py` and
  `sandboxd/stages.py`. `docs/architecture/analysis-pipeline.md` has the
  conformance checklist (C1–C10).
- **Do not hand-edit generated files.** `docs/INDEX.md`, the block between the
  markers in `docs/CURRENT-STATE.md` §3, and the assignment and `cpus =` lines
  in `automation/platform.env` and `misc/*.cfg` are all rewritten by their
  generator. The CPU partition's source of truth is `sandboxd/config.py`.
  Comments in those files *are* hand-maintained — the generator rewrites values
  only.
- **Scripts in `automation/` run under `dash`.** Write POSIX, use `$0` and not
  `${BASH_SOURCE[0]}`, and check with both shells.
- **Untrusted filenames never reach a guest as pasted shell text.** The rule has
  three live copies — `routers/jobs.py`, `sandboxd/naming.py`,
  `manifest.reject_unsafe_name` — and they must not disagree.
- **Never discover a process by matching a rendered command line.**
  `sandboxd/proc.py` compares argv *elements*; CI gates on the idiom.
- Update the comments, checklists and cross-references the change touches, **in
  the same change**. A citation left pointing at text you removed is the same
  defect as a stale comment, one file over.

---

## 2. Test

Run these in this order. The first two are cheap and catch most of it.

### 2.1 Shell — only if you touched a script

```bash
# DEV CONTAINER
bash -n automation/network-setup.sh && dash -n automation/network-setup.sh
shellcheck automation/*.sh
```

`dash -n` is not optional: `bash -n` alone accepts bashisms that fail silently
under `/bin/sh`. Run `shellcheck` bare — it reads `.shellcheckrc` itself, and
that is the form CI runs. The baseline currently disables **one** code
(SC1091) over one file; SC2086 and SC2009 came back when the scripts carrying
their findings were deleted, so a clean run now means more than it used to.

### 2.2 `sandboxd` — needs no infrastructure

```bash
# DEV CONTAINER
platform/.venv/bin/python -m pytest sandboxd/tests -q
```

428 passed in 15s on 2026-09-15. There is no separate sandboxd virtualenv in
the development container; the platform one has what it needs.

It needs the rule sets under `sandboxd/data/`, which are submodules. In a new
clone run `git submodule update --init` first. While one of them is empty the
suite prints one line that says so and runs nothing (`sandboxd/tests/conftest.py`).

**This suite is also the documentation gate.** It re-runs all three generators
with `--check` and the reference checker, so it fails on a stale
`docs/CURRENT-STATE.md`, a stale `docs/INDEX.md`, a drifted `misc/*.cfg`, or a
dead `[link](path#anchor)` anywhere in the repository. When it fails that way,
regenerate — do not edit the generated text:

```bash
# DEV CONTAINER
python3 scripts/gen-current-state.py    # not executable; invoke with python3
scripts/gen-doc-index.py
scripts/gen-xen-configs.py
scripts/check-refs.py
```

### 2.3 `platform` — needs Postgres and an object store

```bash
# DEV CONTAINER
scripts/dev-services.sh                          # idempotent; installs nothing
cd platform && .venv/bin/python -m pytest -q
```

862 passed, 3 skipped in 88s on 2026-09-15. The three skips are the
service-account policy tests, which want `mc` on `PATH`; the browser XSS tests
want `playwright install chromium`. Both skip loudly rather than failing.

**Never run this suite against the deployment.** Its `conn` fixture runs
`TRUNCATE jobs, worker_pipelines, workers RESTART IDENTITY CASCADE`.
`TEST_DATABASE_URL` defaults to `sandbox_platform_test`, which is why it is
safe here and destroys job history there. It was attempted on 2026-08-25 and
failed because that database does not exist on the DomU — **creating it is not
the correct response.**

### 2.4 Secrets — what the push hook will run

```bash
# DEV CONTAINER
scripts/check-secrets.sh --tree     # working tree only, like the hook
scripts/check-secrets.sh            # tree + full history, like CI
```

Enable the hook once per clone — hooks are not cloned with the repository:

```bash
git config core.hooksPath .githooks
```

### 2.5 What cannot be tested here

The development container is not Dom0 and not the DomU. `xl`, `drakvuf`,
`injector`, `vmi-process-list`, `lvcreate`/`lvremove`/`lvs`/`vgs`, `ovs-vsctl`,
`iptables` and `nft` are all out of reach, and so is anything touching the real
Postgres, Garage or running API. Write those down as steps for the host instead
of approximating them — CI cannot substitute either, and says so in
`.github/workflows/static-checks.yml`.

CI runs four jobs on push: `static`, `secrets`, `sandboxd`, `platform`. Only
`sandboxd` fetches the submodules, all five and none of their own. Nothing
in it proves `network-setup.sh` still *executes* — only that it parses.

---

## 3. Commit

```bash
# DEV CONTAINER
git status --short
git diff                      # and `git diff --staged` once you have added
git add -p                    # hunk by hunk; it is how the diff stays reviewable
git commit
```

Subject lines here are imperative sentences describing the effect, not
conventional-commit prefixes — *"Refresh the masthead balance when a job is
charged"*, *"Let create_user.py set a password on an identity that exists"*.
Put the "what it used to do" in the message; the repository explains the
current system, and git explains how it got there.

A runbook is **committed after execution**, not before — see §8.

---

## 4. The gate before push

**If any unpushed commit touches code, a security review runs in a new session
before the push, scoped to `<last-reviewed-sha>..HEAD` plus the working tree if
it is dirty.** Not just uncommitted work: this repository commits too fast for
that to catch anything. Push is the boundary that matters, because Dom0 pulls
this repository and runs it.

Docs-only pushes are exempt. A push containing both docs and code is not.

```bash
# DEV CONTAINER
git log --oneline <last-reviewed-sha>..HEAD     # what the reviewer gets
git push origin master
```

The pre-push hook runs the tree secret scan and refuses the push if it finds
anything. That is the last reversible moment: a secret on the remote needs a
history rewrite *and* a credential rotation, because it has been served to
anyone who fetched.

---

## 5. Deploy — the platform DomU

Checkout `/opt/platform/src`, owned by `platform`; one unit, `sandbox-api`,
which reads `/etc/sandbox_platform/api.env`. The underscore matters:
`/etc/sandbox-platform/` and the unit `sandbox-api-browser` belonged to an
earlier platform, are still named in older runbooks, and do not exist on this
one. Confirm against `docs/CURRENT-STATE.md` §1.3 before assuming any of that is
still true.

**Two routes, and what the change touches decides which:**

| The change touches | Route |
|---|---|
| Only `platform/sandbox_platform/`, `platform/migrations/` or `platform/requirements.txt` | 5.1 to 5.4, by hand |
| What `make web_sandbox` installs: the `sandbox-api` unit, nginx (`automation/web-front.conf`, `platform/garage/objects.conf`), Garage, the certificates | `make web_sandbox`, on Dom0 |

**By hand never across 2026-12-30's upload ticket**, in either direction: the API
puts it into every upload URL and `objects.conf` asks for it, and before that
`objects.conf` refused any query there. With one side new and the other old,
nginx answers 403 to every upload, Dom0's too
(`platform/garage/README.md`, "A form needs a ticket").

`make web_sandbox` checks out **Dom0's own `HEAD`** on the platform, detached, so
that commit has to be pushed first. It then installs the requirements, applies
the pending migrations and restarts Garage, the API and nginx. Three things it
leaves to you: it takes no dump (5.4), it does not stop the API before it
migrates, and it keeps an existing `api.env`, so a new setting still goes in by
hand (5.3). With no job running:

```bash
# DOM0 (Xen), as root
( set -e -o pipefail; cd /root/drakvuf-multios-sandbox
P=$(make -s --eval='address: ; @echo $(VMIP)' address)      # the address that make takes: the one for every line below
make platform_is_ours VMIP=$P
U=postgresql:///sandbox_platform         # the database that make migrates. The API has to use it too
[ "$(ssh -n root@$P "grep '^[^#]*DATABASE_URL=' /etc/sandbox_platform/api.env")" = DATABASE_URL=$U ] || { echo "$P: api.env does not have DATABASE_URL=$U, once and as it stands here: see 5.4" >&2; exit 1; }
at=$(ssh -n root@$P "sudo -u postgres psql -At $U -c 'SELECT max(filename) FROM schema_migrations'")
new=$(ls platform/migrations | grep '^[0-9].*[.]sql$' | tail -1)
[ "$at" = "$new" ] || { echo "$P is at $at and this commit at $new: migrate by hand first, 5.4" >&2; exit 1; }
ssh -n root@$P 'systemctl stop sandbox-api'
L=/root/make-web-$(date +%Y%m%d-%H%M%S).log
make web_sandbox VMIP=$P '.SHELLFLAGS=-e -o pipefail -c' 2>&1 | tee "$L" | tail -40     # without the flags it goes on after a failure
echo "DEPLOYED to $P" )
```

**Without the line `DEPLOYED to …` it failed**, whatever else it printed. Up to
the stop nothing was changed. After it the API can be down, or run without the
rest: find the error in the log, and run the block again. **Candidate**: this block
and those of 5.4 ran with stand-ins for the machines on 2027-01-01, not on Dom0.

- **The address comes from `make`**, not from `Makefile.local` read by eye: of two
  `VMADDR` lines there the last one counts. Each `make` after that gets it as
  `VMIP=$P`, because a line there can also be for one target only, and the platform
  that is asked has to be the one that is stopped and deployed. Without a `VMADDR`
  the block ends there.
- **`make web_sandbox` typed by itself ends with 0 after a failure in the first two of
  its three parts**, and has then restarted the API all the same: the recipe is one
  shell without `set -e`. `.SHELLFLAGS` gives it one (seen with stand-ins, each part
  failing in turn, 2027-01-01).
- **`make platform_is_ours` comes before the stop**: `make web_sandbox` refuses a
  platform that does not name this host, and the API would then stay down. A
  platform from before 2026-12-31 names no host yet:
  `make platform_is_ours VMIP=<the address it names> CONFIRM_PLATFORM=<the same>`,
  once (README, "Whose platform it is"). Only after the plain call has said that it "does not say
  whose platform it is": with the confirmation the platform of another host passes
  as well.
- **A change with a migration is refused here**, because `make web_sandbox` takes no
  dump. So do 5.4 by hand first, dump included, with the new commit checked out.
  This block then finds it applied.

### 5.1 Fetch, without starting it

```bash
# PLATFORM DOMU
cd /opt/platform/src
sudo -u platform git status --short          # expect empty
sudo -u platform git fetch origin
sudo -u platform git pull origin master --ff-only
sudo -u platform git log --oneline -1        # the commit you mean to deploy
```

> **Name the remote and the branch in the pull.** `make web_sandbox` leaves this
> checkout detached, and there a bare `git pull --ff-only` stops with "You are
> not currently on a branch" and changes nothing, while the commands after it go
> on to restart the old code. `git pull origin master --ff-only` moves a detached
> checkout forward.

### 5.2 Dependencies, only if `requirements.txt` changed

```bash
# PLATFORM DOMU
cd /opt/platform/src/platform
sudo -u platform .venv/bin/pip install --require-hashes -r requirements.txt
```

`requirements.txt` is generated: the pins live in `requirements.in`, and the
`.txt` adds the sha256 of every distribution file, so pip installs those files
and nothing else (review M-1, 2026-11-03). Change the `.in`, then regenerate
in the dev container (`pip install uv` once) and commit both:

```bash
# DEV CONTAINER, repository root
uv pip compile --universal --generate-hashes -c sandboxd/requirements.in \
    platform/requirements.in -o platform/requirements.txt
```

The constraint keeps the packages shared with sandboxd at sandboxd's versions,
because CI installs both files into one interpreter.
`sandboxd/tests/test_requirements.py` fails on a `.in` pin the `.txt` lacks, on
a line without a hash, and on a shared package the two pin differently.

### 5.3 Environment, only if the change added settings

Edit `/etc/sandbox_platform/api.env`, then verify with an **anchored** grep —
an unanchored one also matches a line that was commented out rather than
deleted, and answers 1 against a file that is correct:

```bash
# PLATFORM DOMU
sudo grep -cE '^NEW_SETTING' /etc/sandbox_platform/api.env
```

### 5.4 Stop, migrate, start — in that order

The order is the point. New code that cannot read an old row must not serve
traffic during the migration, and a running listener would do exactly that.

```bash
# PLATFORM DOMU, as root. NNNN is the number of the first new migration
( set -e; cd /opt/platform/src/platform
U=postgresql:///sandbox_platform         # the one database: the API's, the dump's and the migration's
[ "$(grep '^[^#]*DATABASE_URL=' /etc/sandbox_platform/api.env)" = DATABASE_URL=$U ] || { echo "api.env does not have DATABASE_URL=$U, once and as it stands here: nothing was done" >&2; exit 1; }
systemctl stop sandbox-api
if systemctl is-active sandbox-api; then echo 'the API still runs' >&2; exit 1; fi
D=$(mktemp /var/backups/sandbox_platform-pre-NNNN-$(date +%F)-XXXXXX.dump)
sudo -u postgres pg_dump -Fc $U > "$D"; ls -l "$D"      # expect: -rw------- root
sudo -u platform env DATABASE_URL=$U .venv/bin/python migrations/run.py --status     # read this before applying
echo 'STOPPED AND DUMPED' )
```

```bash
# PLATFORM DOMU, as root, only after STOPPED AND DUMPED
( set -e; cd /opt/platform/src/platform
U=postgresql:///sandbox_platform         # the one database: the API's, the dump's and the migration's
[ "$(grep '^[^#]*DATABASE_URL=' /etc/sandbox_platform/api.env)" = DATABASE_URL=$U ] || { echo "api.env does not have DATABASE_URL=$U, once and as it stands here: nothing was done" >&2; exit 1; }
sudo -u platform env DATABASE_URL=$U .venv/bin/python migrations/run.py
systemctl start sandbox-api
systemctl is-active sandbox-api
journalctl -u sandbox-api -n 20 --no-pager
echo MIGRATED )
```

**Without `MIGRATED`, look at both before you do anything else**, because the block can
have ended before or after the start of the API:

```bash
# PLATFORM DOMU, as root. Read-only
systemctl is-active sandbox-api; cd /opt/platform/src/platform && sudo -u platform env DATABASE_URL=postgresql:///sandbox_platform .venv/bin/python migrations/run.py --status
```

After a migration that failed, the API is down, and the schema is at the last one that is
`applied`: one migration is one transaction. If all are `applied`, the schema is the new
one, the API may run on it already, and the way back is the dump.

**If a block says that `api.env` does not have that line**, the API may use another
database than the one that is dumped here. Settle that first. The line itself can hold
a password.

`--status` first, and read it. **A digest mismatch on an already-applied file
means an applied migration was edited — stop.** The fix is a conversation, not
a re-run: the file and the live database have silently stopped describing the
same schema, and editing cannot reach a database that already ran the original.

Once applied, a migration is immutable. The next change is a new numbered file
with an `ALTER`. No `BEGIN`/`COMMIT` inside one — the runner owns the
transaction so the schema change and its bookkeeping row commit together.

**The dump comes first because no migration is reversible** — there are no
down-migrations here, by design. **Only root may read it**, because
`tenant_credentials` is in it: the password hashes, and the TOTP secrets in the
clear. `mktemp` makes the file so, and a plain `> file` does not. `postgres` cannot
open it either, so a restore gets it from root's shell, with the API stopped and after
the same look at `api.env` as in the two blocks:
`sudo -u postgres pg_restore --clean --if-exists --single-transaction -d sandbox_platform < DUMP`.

That dump is the rollback. Job rows and the `manifest` JSON cannot be rebuilt;
the store's objects are not in it — so a restore
gives you rows pointing at artifacts the lifecycle rule may since have expired.
**It also brings the worker token of its day back**, which locks `sandboxd` out
when `make sandboxd` has run since: section 9.

---

## 6. Deploy — Dom0

Checkout `/root/drakvuf-multios-sandbox`, virtualenv `.venv-sandboxd`,
environment `/etc/sandboxd/sandboxd.env` at mode 600.

```bash
# DOM0
cd /root/drakvuf-multios-sandbox && git pull --ff-only && git log --oneline -1
```

**Never `git checkout .`, `git stash` or `git reset --hard` here** as long as
`git status` lists the four guest configs in `misc/xen-vms/`. `make` wrote this
host's hardware identity into them until 2026-12-31, and git's versions do not fit
the saved states: `sandboxd` then refuses every Ubuntu and ordinary Windows job
(`docs/TROUBLESHOOTING.md`). `make` writes to `state/xen-vms/` now, which git
ignores, and `state/README.md` has the two commands that move the four there. If
a pull is refused over another file, check out that file by name.

**`git status` says nothing about changes below `drakvuf/`** once `make xen` or
`make sandboxd` has run: their builds patch and move what is in it. It still shows
another commit of `drakvuf`, and `git -C drakvuf status` shows the rest.

**`git pull` does not touch submodules**, and this repository has five:
`drakvuf/`, the engine from our own fork, and four rule sets under
`sandboxd/data/`. A pull that moves a pin leaves that tree at the old commit and
says nothing. Look after every pull:

```bash
# DOM0
cd /root/drakvuf-multios-sandbox && git submodule status    # a leading + : not at its pin
```

| Not at its pin | Then |
|---|---|
| Only trees under `sandboxd/data/` | `git submodule sync && git submodule update --init` |
| `drakvuf` | **`make sandboxd`**, which updates the submodules itself and builds the engine |

**A moved `drakvuf` pin is not deployed until the engine is built.** The binaries
in `/usr/local` are built from this submodule, its own `libvmi` included, and
restarting `sandboxd` alone runs the new Python on the old engine. With
`sandboxd` stopped and no clone running:

```bash
# DOM0 (Xen), as root
( set -e -o pipefail; cd /root/drakvuf-multios-sandbox
cp -a /etc/sandboxd/sandboxd.env /root/sandboxd.env.before-$(date +%Y%m%d-%H%M%S)
make sandboxd 2>&1 | tee /root/make-sandboxd-$(date +%Y%m%d-%H%M).log | tail -40
ls -la /usr/local/bin/drakvuf /usr/local/lib/libvmi.so.0*    # dated now
V=$(/usr/local/bin/drakvuf -h 2>&1 || true); grep -m1 ' v[0-9]' <<< "$V"     # v1.1-<the pin's first digits>
echo INSTALLED )
```

**Without `INSTALLED` it failed**, and nothing is said about the programs that are there:
they can be the old ones.

libvmi and DRAKVUF are built and installed together because they go together.
The target does more than build: it rotates the token of the worker `WORKER_ID`
(this host's name on the platform, `dom0-1` by default), **writes
`sandboxd.env` again from its template, keeping only the injection PIDs** — any
other line you added by hand is in the copy taken above — and reinstalls the
egress responders. What each step prints is in
`docs/runbooks/18-deploy-with-makefile.md` §5.

Dependencies only if `sandboxd/requirements.txt` changed:

```bash
# DOM0
/root/drakvuf-multios-sandbox/.venv-sandboxd/bin/pip install --require-hashes \
  -r /root/drakvuf-multios-sandbox/sandboxd/requirements.txt
```

As for the platform (5.2), the `.txt` is generated from `sandboxd/requirements.in`
with hashes. Change the `.in`, then in the dev container regenerate it, and the
platform's after it, since the platform's is constrained to these pins:

```bash
# DEV CONTAINER, repository root
uv pip compile --universal --generate-hashes \
    sandboxd/requirements.in -o sandboxd/requirements.txt
uv pip compile --universal --generate-hashes -c sandboxd/requirements.in \
    platform/requirements.in -o platform/requirements.txt
```

**capa's rules are the submodule `sandboxd/data/capa-rules`**, so the step above
brings them and nothing is cloned by hand. Without them the job still completes:
the log says "FLARE CAPA rules missing at …" and `cape_results.json` has no
capabilities. A tree somewhere else is named in `sandboxd.env`, in the CAPE
section's own setting:

```
SANDBOXD_POSTPROCESS_CAPE='{"capa_rules": "/path/to/capa-rules"}'
```

The rules' tag need not be `flare-capa`'s: `v10.0.0-2` loads under
`flare-capa==9.4.0` (1,397 rules, 2026-12-28). After moving either pin, check
that they still load together:

```bash
# DEV CONTAINER, repository root
platform/.venv/bin/python -c "import pathlib, capa.loader, capa.rules, capa.rules.cache; print(len(capa.rules.get_rules([pathlib.Path('sandboxd/data/capa-rules')], enable_cache=False).rules))"
```

**A rule of ours with the name of one of theirs is loaded instead of it**: those
are in `sandboxd/data/capa-rules-local` (its `README.md` says how to write one),
each with the hash of the rule it was made from. After a move of the pin
`test_capa_local_rules.py` names those whose rule has changed or is gone; read
what it says now and drop or renew ours.

A clone that an earlier version of this section put into
`sandboxd/postprocessing/data/` is read by nothing.

**The same rules drive the hook lists, and that is a DEV CONTAINER step, not a
Dom0 one.** The generated blocks of `sandboxd/data/hooks.txt` and
`sandboxd/data/so-hooks-linux.txt` come from capa's `api:` features, so a moved
`capa-rules` pin means new rules and a stale hook list — a capa rule naming an
API we do not hook can never fire. Regenerate then, and only then; the output is
committed.

**Two generators write those blocks, and they are not interchangeable.** The
block in `hooks.txt` today is `scripts/gen-hook-lists-speakeasy.py`'s, whatever
its `BEGIN` line says: the header under that line names the Speakeasy, phnt and
capa-rules revisions, `xwin=enabled`, and 120 hooks retained from the list
before. `scripts/gen-hook-lists.py`, the older one, would replace it with a block
that has neither the retained hooks nor the SDK's argument types. The command
line of the last run is not recorded, so this one is reconstructed from the
header:

```bash
# DEV CONTAINER -- Candidate: reconstructed, not run. Speakeasy and the xwin
# splat are not in the repository
cp sandboxd/data/hooks.txt /tmp/hooks.before
platform/.venv/bin/python scripts/gen-hook-lists-speakeasy.py \
  --rules sandboxd/data/capa-rules --speakeasy /tmp/speakeasy --xwin /tmp/xwin \
  --retain-hooks /tmp/hooks.before --compare-hooks /tmp/hooks.before \
  --fail-on-hook-loss --report
git diff --stat sandboxd/data/hooks.txt sandboxd/data/so-hooks-linux.txt
```

Neither is one of the three suite-enforced generators, because of those inputs.
Both write nothing, and name the line, when a DLL, a function or an argument out
of those inputs does not make a hook by name: DRAKVUF refuses the whole list for
a line it cannot read, and hooks by offset for a field too many.
The module docstring of `gen-hook-lists.py` says why the DLL names come from
Microsoft's metadata and what is deliberately left out.

**After `hooks.txt`, the tables read from capemon.** CAPE's signatures ask for
an argument under the name capemon logs it under (`StartAddress`), apimon
prints the prototype's (`StartRoutine`). `cape_plugin/data/api_arguments.json`
maps one to the other and is read out of capemon's own source, by name and,
where the two spell a parameter differently, by position:

```bash
# DEV CONTAINER -- capemon at the revision the tables name in `sources`
git clone https://github.com/kevoreilly/capemon /tmp/capemon && git -C /tmp/capemon checkout 0803997
platform/.venv/bin/python scripts/gen-cape-api-tables.py --capemon /tmp/capemon --arguments-only
```

Correct an entry in the generator (`_HAND_ARGUMENTS`), not in the JSON:
sixteen APIs had been edited in the file, and the next run would have lost
them. `sandboxd/tests/test_cape_argument_names.py` fails when a hooked API
gets a parameter whose CAPE name nothing produces.

The same command types `hooks.txt`'s **outputs**. The generators above give a
pointer the type `lpvoid`, which makes apimon print the address of the
caller's variable; an output needs `lpvoid*`, `pulong` or `pulonglong`, which
print what the call wrote there. A signature that follows a handle compares
the two calls' values, so with the address it never matches. Run it after
every regeneration of `hooks.txt`; `--check` says whether that was forgotten.

And it writes `api_formats.json`, how capemon spells each **number**: eight
hex digits (`0x00000040`) for one it logs as `h`, decimal for `i`. apimon
prints the fewest hex digits for all. `api_tables.cape_numbers` respells them
once, when a call is finished, so a signature taken from upstream works as it
is: do not write `int(x, 16)` into one for an argument capemon logs in
decimal (fifteen had been edited so, and went back with this). The
prototype's name keeps what DRAKVUF printed; pointers are not padded.

**A signature that starts to match has to be read first.** Two of upstream's
habits make ordinary programs match here. A signature that remembers which
file a handle is open on relies on NtClose, which apimon does not report: the
number comes back for another file, so drop the old entry when a call returns
the number, and prefer the name the using call itself has (`HandleName`). And
a path that is excluded with `r"\\device\\"` (doubled backslashes in a raw
string) is not excluded.

**Restarting `sandboxd` means stopping and re-running it.** There is no systemd
unit: `systemctl stop sandboxd` and `journalctl -u sandboxd` both report
nothing, and assuming otherwise is one of the four wrong assertions that caused
`docs/CURRENT-STATE.md` to be written. It runs in the foreground and logs to
stderr, so stop it in its own terminal and start it again:

```bash
# DOM0
cd /root/drakvuf-multios-sandbox
set -a; . /etc/sandboxd/sandboxd.env; set +a
.venv-sandboxd/bin/python -m sandboxd.daemon 2>&1 \
  | tee -a /var/log/sandboxd/$(date +%Y%m%d-%H%M).log
```

Two things that look like a broken install and are not:

- **It exits immediately without the env file sourced.** `Settings.from_env`
  raises `SystemExit` when `SANDBOXD_API`, `WORKER_TOKEN` or
  `SANDBOXD_TOTAL_MIB` is unset — deliberately, because there is no safe
  default for how much memory a Dom0 may hand to clones.
- **It refuses to start if another `sandboxd` or a leftover `dirwatch` binary
  is running.** Two orchestrators on one host allocate the same VLANs with no
  symptom but interference between two live analyses. `pgrep -a dirwatch` and
  stop it.

`sandboxd` provisions the analysis network at every start, so
`network-setup.sh` does not need running by hand — but the bridge itself
(`ovs-vsctl add-br xenbr1`) is still a one-time install step.

### Which host first

| The change | Order |
|---|---|
| Platform only | DomU. Dom0 needs nothing |
| `sandboxd` only | Dom0 |
| Both, compatible | DomU, then restart `sandboxd` |
| The worker protocol or `SANDBOXD_API` itself changes | **Repoint or stop `sandboxd` first.** Taking the endpoint away from a running worker fails as a connection error in a foreground process nobody is watching — see `docs/runbooks/17-deploy-own-identity.md` step 11 |

A new analysis host needs its own credential — tokens are per host, stored as a
sha256, printed once, and `--rotate` cuts a compromised host off immediately:

```bash
# PLATFORM DOMU
cd /opt/platform/src/platform
sudo -u platform DATABASE_URL=postgresql:///sandbox_platform \
  .venv/bin/python create_worker.py <host-name>
```

---

## 7. Verify

The deployment is verified by the runbook's `curl` checks and by looking at the
UI — never by pointing a test suite at it.

1. The API answers, and its startup log is clean.
2. `sandboxd` is claiming: its terminal shows `POST …/api/v1/worker/claim` →
   `200`.
3. **One full analysis.** Submit through the UI, watch it reach a terminal
   state, confirm the balance was drawn down, and open a console session while
   it executes. This is the only acceptance criterion that cannot be checked
   from a development container, and it is the one that matters.

---

## 8. Record what happened

| What you have | Where it goes |
|---|---|
| The commands that worked, with pasted output and a date | a runbook — written at the repository **root**, executed, then moved to `docs/runbooks/NN-` in the same change that fills its `EVIDENCE` blocks |
| A command that turned out to be wrong, a dead end, an error meaning something other than what it says | `docs/TROUBLESHOOTING.md`, symptom-first. **The runbook gets the right command, not both** — plus a one-line pointer wherever a reader could repeat the mistake |
| A value that is now wrong but still appears correct elsewhere | `docs/CURRENT-STATE.md` §2 |
| Work that landed | tick the box in `docs/checklists/` — never without evidence |

A runbook lives at the root until it is executed because
`gen-current-state.py` counts `docs/**/*.md` off the filesystem: a new file
under `docs/` fails `sandboxd/tests/test_current_state.py` until the generator
is re-run. Regenerate and commit in the filing change, then confirm the new row
reads `yes` in §3.

Commands you wrote but have not run on this project's Dom0 are labelled
**Candidate**. They are not working commands until they are evidenced, and a
Candidate must never appear inside an `EVIDENCE` block.

---

## 9. Rollback

| Layer | How |
|---|---|
| Code, either host | `git checkout <previous-sha>` in the checkout, then restart that host's service |
| Schema | stop `sandboxd`, then restore the `pg_dump` taken in §5.4. There are no down-migrations. **If `make sandboxd` has run since the dump, `sandboxd` then gets 401**, because the restored database knows the token of before: put the `WORKER_TOKEN=` line of the copy that §6 took before the first such run back into `sandboxd.env`, or run `make sandboxd` once more |
| A DomU environment change | `api.env` is not in git — keep the previous value in the runbook step that changed it |
| A worker credential | `create_worker.py --rotate`; the old token stops working immediately, an open console within 30 s |

---

## Traps that bite during this workflow specifically

- **A clean `shellcheck` is not a clean script.** Read `.shellcheckrc` first.
- **`0–5` is not `0,2,4,6,8,10`.** Under `smt=0` the online P-cores are the
  evens, so a CPU range written for the old nested topology resolves to a
  sparse set overlapping Dom0. Confirm with `xl cpupool-list -c` before
  changing a pinning.
- **`/etc/default/grub.d/xen.cfg` decides the Xen boot line, and has failed
  silently both ways.** With `drakvuf-bundle` installed it computed Dom0's
  resources and replaced what was set by hand; with the bundle removed it made
  `update-grub2` write nothing and still exit 0. `make xen` installs
  `automation/xen-grub.cfg` there instead. Re-read `xl info xen_commandline`
  after any `update-grub2`, including one run for an unrelated reason, and
  never purge `xen-hypervisor` — that deletes the file. `CURRENT-STATE.md` §1.2
  has the WATCH.
- **The DomU boots a kernel that lives on Dom0.** `apt upgrade` inside the
  guest updates `/boot` and the modules but not what Xen boots, so the domain
  comes back on the old kernel against new modules. Re-copy procedure:
  `platform-domu.md` §F2.
- **Do not run `playwright install` on the deployment.** 47.7 MB landed there
  once already.
- **A blank `EVIDENCE` block never proves an operation did not happen.** It
  proves nobody recorded output. Ask before reporting something as undone.

## Related

- `CONTRIBUTING.md` — the lifecycle, the review gates, the issue workflow, and
  the comment policy in full.
- `CLAUDE.md` — the same rules in short form, plus the non-obvious things that
  have caused real defects.
- `docs/CURRENT-STATE.md` — every deployment fact this file deliberately does
  not repeat.
- `docs/workflow-ci.md` — what each CI tier is for, and what the unbuilt ones
  would cover.
- `platform/README.md` — migrations and the local Postgres and object store in detail.