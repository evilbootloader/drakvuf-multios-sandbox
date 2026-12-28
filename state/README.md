# Xen saved-state images

`xl save` memory images for the sandbox template domains, one per target
OS, named after the origin domain:

```
state/ubuntu_sandbox.bak
state/windows_sandbox.bak
state/windows_gpu_sandbox.bak (the template with the display card)
state/android_sandbox.bak     (when the Android template exists)
```

**Not tracked in git** — `.gitignore` excludes `*.bak`, and these are
multi-gigabyte VM memory dumps that can contain in-guest data from
whenever the template was saved. This directory is committed only so a
fresh checkout has somewhere to put them.

## Who reads them

`sandboxd/stages.py` derives the path from the repository root and the
origin domain (`StageConfig.saved_state`):

```python
return self.repo_root / "state" / f"{self.origin(os_)}.bak"
```

That derivation is the point. Before issue #4 the origin was a parameter
while the restore path was a hard-coded `/home/user/Documents/...`
constant, so nothing stopped a clone from getting one domain's disk
snapshot with another domain's memory image. Now the two names come from
the same value and cannot disagree. The Perl clone builder that first
derived it this way (via `FindBin`) was deleted 2026-09-15; the property
was kept deliberately.

`sandboxd/clone.py` pre-checks the path before it creates anything, and
names it in the error — everything checkable without creating state is
checked first, so a missing image costs nothing and says what it is.

## The config beside it

`state/<origin>.cfg` is a copy of `misc/xen-vms/<origin>.cfg` as it was when
the image was saved. A clone needs both to describe the same machine, and git
tracks a plain version of the file in `misc/xen-vms/` that lacks this host's
hardware identity: any `git checkout` of it breaks every clone. `sandboxd`
compares the template with the config inside the image before each clone and
refuses the job when they differ; copying this file back is the repair.
Not tracked, like everything else here: it carries the identity.

## The display card's firmware

`state/<PCI address>.rom` and `.flash`, `0000-01-00.0.…` here, are what
`sandboxd` compares the card's option ROM and whole flash with around every
analysis that has it. `scripts/gpu-firmware.py save` makes them
(`docs/runbooks/19-gpu-passthrough.md` §2); without them the card is not offered.
`….changed-<sha256>.…` beside them is what was found when they differed
(`docs/TROUBLESHOOTING.md`, "The display card's firmware changed").

## Producing one

Out-of-band, once per sandbox template, and **not** part of an analysis
run. See `docs/checklists/ubuntu.md` and `docs/checklists/android.md` for
the full procedure — in outline, boot the template domain, bring it to
the state every clone should start from (including the long-lived process
whose PID becomes `INJECTION_PID`), then `xl save` it.

Re-saving a template almost certainly changes that PID. It lives in
`/etc/sandboxd/sandboxd.env` on Dom0, not in the repository:

| Guest | Variables |
|---|---|
| Ubuntu | `SANDBOXD_INJECTION_PID_UBUNTU`, always 1 |
| Windows | `SANDBOXD_INJECTION_PID_WINDOWS` (`explorer.exe`) and `SANDBOXD_INJECTION_PID_WINDOWS_NETCFG` (`services.exe`, for the network step) |
| Windows with the display card | `SANDBOXD_INJECTION_PID_WINDOWS_GPU` and `SANDBOXD_INJECTION_PID_WINDOWS_GPU_NETCFG` |
| Android | `SANDBOXD_INJECTION_PID_ANDROID`, by hand |

`make setup_hooks_ubuntu`, `setup_hooks_windows` and `setup_hooks_windows_gpu`
write theirs while the template runs, before you save it; do not restart the
guest in between. After a save made any other way, write them by hand and
restart `sandboxd`. Otherwise every injection attaches to nothing — **and it
fails silently**, because `injector` attaches to whatever holds the PID.
`docs/CURRENT-STATE.md` §2b lists the values that are valid only for the
`.bak` they were read from.