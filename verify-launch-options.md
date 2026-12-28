# Verify the drop location, subfolder, command line and results cleanup

> **Status: NOT EXECUTED.** Written 2026-11-01, parked at the repository root
> until its EVIDENCE blocks are filled, then filed as `docs/runbooks/NN-…`
> (the `runbook` skill). **Every command below is Candidate.** None has run
> on this project's Dom0. Parts A, B, C and E were rewritten 2026-12-28 for the
> files a job leaves now, `cape_results.json` and `trace.log.gz`; the code this
> verifies has been deployed since November, so part A only checks for it.

What this verifies (design: `docs/architecture/analysis-pipeline.md`, "Where
the sample is dropped, and its command line"):

1. A job that chooses nothing runs exactly as before: default folder, no
   `mkdir`, `exec "$1"`.
2. A chosen location and subfolder are where the sample actually runs from,
   on each guest.
3. The subfolder exists before `writefile` lands, and how long that took.
4. Linux arguments arrive as separate argv elements, hostile text included.
5. Windows arguments follow the file name. A command line with a cmd.exe
   metacharacter loses the delay, keeps its bytes, and the job says so. A
   `.ps1` gets the delay too.
6. The form shows the analysis username from the Makefile.
7. A completed job's results directory is deleted on Dom0 after its upload;
   a failed one is kept.

Code: `sandboxd/guests.py` (`resolve_launch`, `argv_make_drop_dir`,
`_linux_launch`, `_windows_launch`, `launch_caveat`), `sandboxd/stages.py`
(`_deliver_into_subdir`), `platform/sandbox_platform/launch.py`.

Use a **benign test binary** that prints its own path and argv, never a real
sample. One per guest:

- Ubuntu and Android: a static ELF.
- Windows: a console `.exe`.

---

## A. Deploy

Both hosts have had this code since November 2026, migration
`0013_launch_options.sql` included. To deploy something newer first, follow
`docs/DEVELOPING.md` §5 and §6. Then check the name both sides use for the
analysis user:

```bash
# PLATFORM DOMU
grep -n '^ANALYSIS_USERNAME=' /etc/sandbox_platform/api.env || echo "unset: the form shows 'user'"
```

If it is unset, add the line by hand with the Makefile's `ANALYSIS_VM_USER`,
keep mode 600, and restart `sandbox-api`. `make web_sandbox` does not add it: it
keeps an `api.env` that is already there.

```bash
# DOM0
grep -n '^SANDBOXD_ANALYSIS_USERNAME=' /etc/sandboxd/sandboxd.env
```

Expect the same name. `sandboxd/config.py` has only the default.

**Parts B–E read each job's results on Dom0**, which `sandboxd` now deletes
after a successful upload. Set `SANDBOXD_KEEP_RESULTS=1` in
`/etc/sandboxd/sandboxd.env` for those parts; Part G sets it back.

Then restart `sandboxd` as `DEVELOPING.md` §6 gives it. With the switch set,
the start-up log says `results directories are kept after upload`.

```text
EVIDENCE A
```

---

## B. Nothing chosen is unchanged

Submit the Ubuntu test binary with the Execution fields left alone. When it
completes:

```bash
# DOM0 -- J is the job id
J=<job-id>
grep -c '"/usr/bin/mkdir"' /var/log/sandboxd/*.log || echo "no mkdir injected"
python3 - /var/lib/sandboxd/results/$J/cape_results.json <<'EOF'
import json, sys
for p in json.load(open(sys.argv[1]))["behavior"]["processes"]:
    print(p["process_id"], p["parent_id"], "launcher" if p.get("launcher") else "-",
          p["module_path"], "|", p["environ"].get("CommandLine"))
EOF
```

It prints one line per process of the sample: PID, parent, `launcher` for
`sandboxd`'s own, the program, its command line. Expect `no mkdir injected`, and
the sample's program under the Desktop path that CURRENT-STATE §1.4 gives.

```text
EVIDENCE B
```

---

## C. Ubuntu: `/tmp`, a subfolder, hostile arguments

In the form, choose **ubuntu**, **Temp — /tmp**, subfolder `a b/c`, and
arguments:

```text
--name 'two words' '$(id)' ';' "x\"y"
```

The "Runs as" line should read `/tmp/a b/c/<file> --name 'two words' …`. After
the job completes:

```bash
# DOM0
J=<job-id>
python3 - /var/lib/sandboxd/results/$J/cape_results.json <<'EOF'
import json, sys
for p in json.load(open(sys.argv[1]))["behavior"]["processes"]:
    print(p["process_id"], p["parent_id"], "launcher" if p.get("launcher") else "-",
          p["module_path"], "|", p["environ"].get("CommandLine"))
EOF
grep -h 'injector writefile\|injector mkdir' /var/log/sandboxd/*.log | tail -5
```

Expect:

- The sample's program is `/tmp/a b/c/<file>`.
- The binary's printed argv shows **five** separate arguments: `--name`,
  `two words`, `$(id)`, `;`, `x"y`. Read it from the screenshot strip or the
  binary's own output file: the command line above is one string and does not
  show where one argument ends.
- The number of `writefile` attempts, which is the measured answer to
  `DROP_DIR_TIMEOUT`.

```text
EVIDENCE C
```

---

## D. Android: a subfolder under `/data/local/tmp`

**Not possible on Dom0 as of 2026-12-28**: it has no saved Android state
(CURRENT-STATE §1.4). When it has one: choose **android**, subfolder `drop`,
arguments `-v 1`. Expect the sample's program to be
`/data/local/tmp/drop/<file>`, with two arguments. Then submit any benign APK
with arguments set: it should complete, and its notes should read "command
line not passed: an APK is started by its launcher activity".

```text
EVIDENCE D
```

---

## E. Windows: a location, a subfolder, both launch forms

1. Choose **windows**, **ProgramData**, subfolder `Vendor (x86)`, arguments
   `/S /D=C:\x`. Expect the sample under `C:\ProgramData\Vendor (x86)\` and a
   child of `cmd.exe` (the delayed form). The job has no launch note.
2. Same, but arguments `--out "C:\a b"`. Expect the sample started directly,
   with the quote intact in its command line. The job's notes say "started
   without the 5s launch delay".
3. A benign `.ps1` that writes its arguments to a file, arguments
   `-Mode quiet`. Expect `powershell.exe` as a child of `cmd.exe` (the
   delayed form, new for `.ps1` on 2026-11-01), `-Mode quiet` reaching the
   script, and no launch note.

For each:

```bash
# DOM0
J=<job-id>
python3 - /var/lib/sandboxd/results/$J/cape_results.json <<'EOF'
import json, sys
for p in json.load(open(sys.argv[1]))["behavior"]["processes"]:
    print(p["process_id"], p["parent_id"], "launcher" if p.get("launcher") else "-",
          p["module_path"], "|", p["environ"].get("CommandLine"))
EOF
```

In the delayed form the sample's parent is the `cmd.exe` marked `launcher`; in
the direct one there is no such `cmd.exe`.

```text
EVIDENCE E
```

---

## F. The form

On the deployment's submit page:

- The location select shows `/home/<ANALYSIS_VM_USER>/…` for ubuntu.
- It switches to the `C:\Users\<ANALYSIS_VM_USER>\…` list for windows, and
  to `/data/local/tmp` alone for android.
- A subfolder of `../x` is refused on the page with "not a plain relative
  path".

```text
EVIDENCE F
```

---

## G. Results are deleted after upload

Set `SANDBOXD_KEEP_RESULTS=0` in `/etc/sandboxd/sandboxd.env` and restart
`sandboxd`. The start-up log no longer says `results directories are kept`.
Submit the Ubuntu test binary twice, with nothing chosen. Let the first
complete; cancel the second while it is `executing`, so it ends `cancelled`.

```bash
# DOM0 -- J1 completed, J2 cancelled
ls -d /var/lib/sandboxd/results/<J1> 2>/dev/null || echo "J1 removed after upload"
ls -d /var/lib/sandboxd/results/<J2>
```

Expect the `echo` line for J1, and J2's directory listed. Also check that
J1's artifacts still download from its job page.

```text
EVIDENCE G
```

---

## After execution

- Fill every EVIDENCE block, then move this file to
  `docs/runbooks/NN-verify-launch-options.md`.
- Tick the boxes in `docs/checklists/platform.md` that the evidence supports.
- Update the 2026-11-01 row in `docs/CURRENT-STATE.md` §1.5. Remove
  "Candidate" from each location that Part C, D or E exercised.
- Replace `DROP_DIR_TIMEOUT`'s "UNMEASURED" with the Part C number.
- Leave `SANDBOXD_KEEP_RESULTS=0` as Part G set it.
- Regenerate, per the `runbook` skill.
