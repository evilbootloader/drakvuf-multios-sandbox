# Verify and deploy: whose rights the sample starts with

> **Status: PARTLY EXECUTED.** Part A ran on Dom0 on 2026-12-26, with this code
> in a scratch directory and disposable clones. **Parts B and C are Candidate**:
> the code is not deployed. Parked at the repository root until they have run,
> then filed as `docs/runbooks/NN-…` (the `runbook` skill).

Design: `docs/architecture/analysis-pipeline.md`, "Whose rights the sample starts
with".

---

## A. In clones on Dom0 (2026-12-26)

### Which process to inject into

`injector … -m execproc -e /usr/bin/true`, twelve times at irregular moments in one
clone of `ubuntu_sandbox` for each process; seconds until it returned:

```
gnome-shell: 0.9 1.2 49.1 3.4 47.4 5.8 8.9 30.9 3.2 48.9 10.1 35.4
PID 1:       6.6 11.2 6.7 9.0 14.9 8.6 26.2 0.8 2.9 0.8 11.6 22.8
```

`tracker-miner-fs-3` took 40.6 and 60.8 s, `gsd-color` 38.2 and 59.9 s. `systemd
--user` ended with `PrematureBreak` after 90 to 100 s every time, also when a root
loop in the guest tried to keep it busy. So a user's job is injected into PID 1 like
every other and drops root itself.

On Windows a harmless program wrote down who it was, started in four ways:

| Started from | It ran as |
|---|---|
| `explorer.exe`, as always | `carlos`, medium integrity, not elevated, session 1 |
| `explorer.exe`, verb `runas`, consent prompt off | `carlos`, high integrity, elevated, session 1, desktop `Default` |
| `services.exe` (the network step's) | `SYSTEM`, session 0, window station `Service-0x0-3e7$` |
| `taskhostw.exe`, the elevated one of two | as with `runas` |

### Whole jobs

Through `stages.Analysis` with only the platform faked: fetch, clone, preconfig, trace,
collect, report. Offline, 20 s of trace, the default plugins. The samples are a
script and an EXE that write down who they are and what they can reach.

| Job | The sample ran as | Seen besides |
|---|---|---|
| Ubuntu, nothing chosen | uid 0, all capabilities, in `/` | its environment is as before the change plus `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`, `XDG_RUNTIME_DIR`; X11 answers, the user's session bus and manager do not |
| Ubuntu, nothing chosen, a file of a ZIP; and a launch command with a pipe | the same, in the sample's folder | the same four variables |
| Ubuntu, `user`, arguments `u 'two words' $HOME` | uid 1000 with `carlos`'s groups, no capabilities, in `/home/carlos/Desktop` | `/etc` not writable, `sudo -n` asks for a password; session bus, user manager and X11 answer; it can delete its own file |
| Ubuntu, `user`, in `/tmp/a b/c` | the same, in that folder | the folder is `carlos`'s |
| Ubuntu, `user`, a file of a ZIP | the same, in `…/Desktop/app` | the unpacked files are `carlos`'s |
| Ubuntu, `user`, a launch command with a pipe | the same | both programs of the line |
| Windows, nothing chosen | medium integrity, parent `explorer.exe` | consent setting 5, as saved |
| Windows, `admin`, with and without arguments | high integrity, elevated, session 1 | can write to `C:\Windows`; the consent setting reads 0 |
| Windows, `admin`, `50% & x.exe` | the same, parent `explorer.exe` | started without the launch delay, and the notes say so |
| Windows, `admin`, a launch command | `whoami /groups`: `High Mandatory Level` | |
| Windows, `admin`, the display card's template, no card | high integrity, elevated | its own `explorer.exe` and `services.exe` PIDs |

In every report of a Windows job as administrator `cmd.exe`, `conhost.exe` and
`PING.EXE` are `launcher`, and the signatures are those of the same EXE with default
rights. A script that only sleeps, on Ubuntu, was run with both rights: the user's
report has no signature that root's does not have.

**With `runas` Windows ignores the working directory it is given.** A script out of a
ZIP, which looks for the file beside it and starts `who.exe` by its bare name:

| Job | Working directory | The file beside it | `who.exe` |
|---|---|---|---|
| Default rights | `…\Desktop\app` | found | started |
| `admin`, folder given with DRAKVUF's `-c` (not kept) | `C:\Windows\System32` | not found | not started |
| `admin`, `cmd.exe` goes to the folder first | `…\Desktop\app` | found | started |
| `admin`, the same with a launch command | `…\Desktop\app` | found | started |

**"The sample was not seen to start"** is in the notes of a Windows program whose name
`cmd.exe` cannot take, and it is traced to the end of DRAKVUF's own time. It is so
with default rights too: started without the delay, it runs before `procmon` does.

### Real windows

A program that opens a window and says in it who it runs as: on Ubuntu a GTK one
(`zenity`) and a plain X11 one (`xev`), on Windows an EXE of its own.

| Job | Its window | What the program wrote down |
|---|---|---|
| Ubuntu, root (default) | on the screenshots | both windows still open after 20 s |
| Ubuntu, user | on the screenshots | both windows still open after 20 s |
| Windows, user (default) | seen by the operator | visible, integrity `0x2000`, session 1 |
| Windows, administrator | seen by the operator | visible, integrity `0x3000`, session 1 |

The operator watched the Windows ones with `remote-viewer`, which is why those jobs have
few screenshots (`docs/TROUBLESHOOTING.md`, "Screenshots stop in the middle of a job").

**Root got the display after a first run without it**: the same job ended with `cannot
open display`, and with the variables set by a launch command it had its windows. A
process of PID 1 can show a window; it only has to be told where. Not tried: a program
that needs the user's session bus, which refuses root.

### How often it works

Two jobs at a time, Ubuntu on one VLAN and Windows on another, each guest's two kinds
in turn; 12 s of trace, no report. Counted is what the sample itself wrote down: it ran,
with the rights the job asked for, and on Ubuntu as the user with the session bus:

| Job | Started as asked |
|---|---|
| Ubuntu, root (default) | 15 of 15 |
| Ubuntu, user | 15 of 15 |
| Windows, user (default) | 14 of 15 |
| Windows, administrator | 15 of 15 |

After root had got the display, Ubuntu alone, again in turn. Counted only when X11
answered the sample too:

| Job | Started as asked |
|---|---|
| Ubuntu, root (default) | 15 of 15 |
| Ubuntu, user | 15 of 15 |

The Windows job that was lost chose nothing new: `drakvuf exited 3` after 9 s, before the sample
started. That is the note of the crash in `docs/TROUBLESHOOTING.md` that takes about one
Windows clone in forty; this guest was not read, so that it is the same is **not
confirmed**. Fifteen jobs of a kind do not rule out a failure of one in ten. The feature
adds no injection to a job.

---

## B. Deploy — Candidate

**Dom0 first, then the platform.** An older `sandboxd` ignores the new field of a
lease: it would run the sample with the guest's default rights, and the report would
not say so. A newer `sandboxd` with an older platform runs every job with the default
rights, and Ubuntu's root then has the display already. There is nothing to set: no new PID, no new package, no change to a template.

1. Commit, the security review, push (`CONTRIBUTING.md`, "Security review gate").
2. Dom0, with no job running (`docs/DEVELOPING.md` §6), then start the daemon again:

   ```bash
   # DOM0
   cd /root/drakvuf-multios-sandbox && git pull --ff-only && git log --oneline -1
   ```

3. The platform (`docs/DEVELOPING.md` §5.1 and §5.4): fetch, `pg_dump`, stop,
   migrate, start. `--status` must name `0021_run_as.sql` and nothing unexpected
   before it.

## C. One job of each kind — Candidate

1. Through the form, Ubuntu, "Run the sample as" the user without root: a script with
   `id >/tmp/x; cat /tmp/x`. The job page says "Run as", and the report has `id`
   with user ID 1000.
2. Through the form, Windows, as administrator: a harmless EXE. Its window is on the
   screenshots and there is no consent prompt on them.
3. "Run again" of both: the second job says the same under "Run as".
4. A job that chooses nothing, on each guest, against an earlier report of the same
   sample. On Ubuntu a sample with a window now shows it, and does more than it did.
