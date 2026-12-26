# Verify and deploy: launch command, and a file out of a ZIP or 7z

> **Status: PARTLY EXECUTED.** Part A ran on Dom0 on 2026-12-26, with this code
> in a scratch directory and disposable clones, and the Ubuntu image got 7-Zip
> (part A2). **Parts B and C are Candidate**: the code is not deployed. Parked at the repository root until they have run, then
> filed as `docs/runbooks/NN-…` (the `runbook` skill).

Design: `docs/architecture/analysis-pipeline.md`, "A launch command, and a file
out of a ZIP or 7z".

---

## A. In clones on Dom0 (2026-12-26)

Whole jobs through `stages.Analysis` with only the platform faked: fetch, unpack,
clone, preconfig, trace, collect, report. Offline, VLAN 3, 20 s of trace, the
default plugins. The samples are harmless programs that write down how they were
started: their path, working directory, command line, and whether the DLL beside
them loaded. The ZIPs were made with Dom0's `7z`, password `infected`.

| Job | Started as | Working directory | DLL beside it |
|---|---|---|---|
| Plain EXE, the control | `explorer.exe` starts it, as always | `C:\Windows\system32` | — |
| AES ZIP, `app/run.exe` | `"C:\Users\carlos\Desktop\app\run.exe"` | `…\Desktop\app` | loaded |
| Plain DLL, `regsvr32.exe /s {sample}` | `regsvr32.exe  /s "…\Desktop\probe.dll"` | `…\Desktop` | — |
| AES ZIP, `app/lib.dll`, `rundll32.exe {sample},Start dll && echo %USERNAME% \| find "a" >…` | `rundll32.exe  "…\Desktop\app\lib.dll",Start dll`; the pipe's file holds `carlos` | `…\Desktop\app` | loaded |
| Old-cipher ZIP, `app/go.js`, in Temp, subfolder `in x` | `WScript.exe "…\Temp\in x\app\go.js"`, which starts `run.exe` by its bare name | `…\Temp\in x\app` | loaded |
| Old-cipher ZIP, `app/go.bat` | `cmd.exe`, which starts `run.exe` by its bare name | `…\Desktop\app` | loaded |
| AES ZIP, `app/50% & x.exe` | directly, without the launch delay, and the notes say so | `…\Desktop\app` | loaded |
| `sample.7z`, `"C:\Program Files\7-Zip\7z.exe" x -y -pinfected {sample} >nul && app\run.exe from7z` | `app\run.exe  from7z`; `7z.exe` is in the report as the sample too | `…\Desktop` | loaded |
| AES ZIP, wrong password | failed in 0 s, no clone: `wrong password for …` | | |
| Ubuntu, script `a $(id) run.sh`, the control | arguments `one`, `two words` | `/` | — |
| Ubuntu, AES ZIP, the same script | arguments `one`, `two words`, `$HOME` | `/home/carlos/Desktop/app` | read |
| Ubuntu, old-cipher ZIP, `X=1; echo hi \| cat >/tmp/pipe && {sample} one "two words" $X` | arguments `one`, `two words`, `1`; `/tmp/pipe` holds `hi` | `/home/carlos/Desktop/app` | read |

In every Windows report `cmd.exe`, `conhost.exe` and `PING.EXE` are `launcher`
and what the command started is the sample; for the `.bat`, `cmd.exe` is the
sample. Nothing was left in the staging directory.

Unpacking in the guest, 1,004 files: 2.2 s on Windows, 1.3 s on Ubuntu.

The same with a `.7z` upload, made by Dom0's 7-Zip 23.01. `max.7z` is packed as
programs are at the highest setting (BCJ2), with its content and its list of files
encrypted; `open.7z` is a standard one:

| Job | Started as | Working directory | DLL beside it |
|---|---|---|---|
| `max.7z`, `app/run.exe` | `"C:\Users\carlos\Desktop\app\run.exe"` | `…\Desktop\app` | loaded |
| `open.7z`, `app/go.js`, in Temp, subfolder `in x` | `WScript.exe "…\Temp\in x\app\go.js"`, which starts `run.exe` by its bare name | `…\Temp\in x\app` | loaded |
| `max.7z`, wrong password | failed in 0 s, no clone: `wrong password for the 7z, or it is damaged` | | |
| Ubuntu, `max.7z`, the script | arguments `one`, `two words`, `$HOME` | `/home/carlos/Desktop/app` | read |
| Ubuntu, `sample.7z`, `7z x -y -pinfected {sample} >/tmp/7z.txt && chmod +x app/a* && app/a* one 'two words'` | arguments `one`, `two words`; `7z` is in the report as the sample too, and `linux_archive_collection` and `linux_chmod_then_exec` fire | `/home/carlos/Desktop` | read |

**A `.bat` or `.cmd` is traced to the end of DRAKVUF's own time**, with the note
"the sample was not seen to start": `cmd.exe` runs it in itself, so no process
is created under its name. That is so for one submitted without a ZIP too.

### Guests that died

Some Windows clones die before the sample starts, with the blue screen
`CRITICAL_PROCESS_DIED` of `docs/TROUBLESHOOTING.md` ("`drakvuf exited 3`"). A
ZIP job makes more injections than a plain one, so both kinds were run in turn
to see whether it loses more guests:

| Run | ZIP jobs lost | Plain jobs lost |
|---|---|---|
| First, stopped early | 1 of 7 | 0 of 8 |
| Up to the trace | 2 of 40 | 1 of 40 |
| With DRAKVUF tracing | 1 of 40 | 0 of 40 |
| Up to the trace, network configured before the ZIP is unpacked (not kept: no better) | 1 of 40 | 1 of 40 |
| **All** | **5 of 127** | **2 of 128** |

Six of the seven were read before their teardown and are the same crash:
`services.exe`, PID 732, exit status `c0000005`. The seventh, a ZIP job, is an
`injector` that did not return from starting `tar` and was ended after 178 s; its
guest was not looked at, so the cause is **unknown**. It did not happen again in
the next 80 jobs.

One more run is not counted: two copies of the test program had shared the
clones' names.

**The difference is not established** (Fisher's exact test, p = 0.28), and
neither is its absence: a ZIP job may be up to a few percent more likely to lose
its guest. Twelve more Windows jobs, with a `.7z`, lost one; its log was
overwritten, so its cause is **unknown** (6 of 139 against 2 of 128: p = 0.29).
On Ubuntu none of 27 `.7z` and 27 plain jobs was lost. A job lost this way ends as `completed` with "the sample was not seen
to start" in its notes, as a plain one does; the one with the stuck `injector` ended as
`failed`. Submit it again.

---

## A2. 7-Zip in the Ubuntu image (EXECUTED on Dom0, 2026-12-26)

The Windows image has 7-Zip already (`autounattend.xml`). `make
ubuntu_analysis_vm` installs `p7zip-full` since this day; the existing image got
the same two packages, `p7zip` and `p7zip-full` 16.02+dfsg-8:

1. **The golden volume `ubuntu`**: the packages installed in it offline. They are
   the only two that changed.
2. **The template `ubuntu_sandbox` and `state/ubuntu_sandbox.bak`**: the old saved
   state was restored on a snapshot of the old template's disk, the packages were
   installed in it by injection, and it was saved again. So the desktop, its
   resolution (1680x1050) and what was set up in it by hand are as they were.

**A template booted anew from the golden volume was tried first and not kept**: its
screen had blanked and locked before the save, so every clone began with a black
640x480 screen (`docs/TROUBLESHOOTING.md`, "Every screenshot of an Ubuntu job is
black, 640x480").

Clones of the new template: `7z` on the `PATH`, `systemctl is-system-running` says
`running`, the desktop is on the screen, and the Ubuntu jobs above ran on it.
**Every Ubuntu job starts about 6 s later than on the old one.** An injection waits
until `systemd` next runs, and a saved state fixes when that is, the same in every
clone: old and new were timed in turn, and the waits repeated to within 0.2 s. For
the same reason an Ubuntu job with an archive takes about 45 s longer than one
without: it needs three more injections.

**The image from before was deleted the same day**, on the operator's word:
`ubuntu_pre7zip`, `ubuntu_sandbox_pre7zip` and `state/ubuntu_sandbox.bak.pre7zip`.
The current volumes and saved states were unchanged by it, and a clone made
afterwards had its desktop on the screen. There is no way back to the image
without 7-Zip.

---

## B. Deploy — Candidate

**Dom0 first, then the platform.** An older `sandboxd` ignores the new fields
of a lease: it would open the ZIP itself as the sample, and the report would not
say so. A newer `sandboxd` with an older platform runs every job as before.

1. Commit, the security review, push (`CONTRIBUTING.md`, "Security review gate").
2. Dom0, with no job running (`docs/DEVELOPING.md` §6). The second command is
   needed once: AES ZIPs are read with `pycryptodome`, which was not there.

   ```bash
   # DOM0
   cd /root/drakvuf-multios-sandbox && git pull --ff-only && git log --oneline -1
   .venv-sandboxd/bin/pip install --require-hashes -r sandboxd/requirements.txt
   .venv-sandboxd/bin/python -c "import Crypto; print(Crypto.__version__)"     # expect: 4.2.0
   ```

   Then start the daemon again.
3. The platform (`docs/DEVELOPING.md` §5.1 and §5.4): fetch, `pg_dump`, stop,
   migrate, start. `--status` must name `0020_launch_command_and_zip.sql` and
   nothing unexpected before it.

## C. One job of each kind — Candidate

1. Through the form, Windows: a harmless ZIP with a password and an EXE that
   needs a DLL beside it. The form lists its files and asks for the password;
   the job page names the file under "Started". Then the same as a `.7z` made
   with "Encrypt file names": the files are listed once the password fits. The
   form must be open over https, or the browser refuses to decrypt.
2. Through the form, Windows: a DLL with `rundll32.exe {sample},<export>`. The
   job page shows the command under "Launched with".
3. A ZIP with a wrong password: `failed`, with that reason, and no clone in
   `xl list`.
4. Android: a native ELF out of a ZIP. **Never run there**: `/system/bin/tar`, its
   options and the time it takes are assumed. On 2026-12-26 Dom0 had no
   `state/android_sandbox.bak`, so no Android clone could be made.
5. A job that chooses nothing, on each guest, against an earlier report of the
   same sample.
