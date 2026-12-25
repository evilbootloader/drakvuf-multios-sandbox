# 20. Deploy the fixes of 2026-12-24

The changes for the findings of the 2026-12-24 review: the engine (libvmi,
DRAKVUF), `sandboxd`, the signatures and the platform. Written before the
deployment; the tests named here ran in the development container, in
disposable clones on Dom0 and in a throwaway VM, never on the running service.

Either machine can go first: no request between Dom0 and the platform has
changed its form.

## 1. Commit and push, innermost first

Three submodules have changes, and each pin has to exist on its remote before
the repository around it names it:

1. `drakvuf/libvmi` (branch `stable`)
2. `drakvuf` (`develop`, then `stable`, which the lab runs), with the new libvmi pin
3. `sandboxd/data/cape-community` (`stable`)
4. this repository, with the two pins

## 2. Dom0

Look first, with no job running:

```bash
# DOM0 (Xen), as root. Read-only
systemctl is-active sandboxd; xl list; du -sh /var/lib/sandboxd/results; ls /var/lib/sandboxd/results | wc -l; awk -F= '/^WORKER_TOKEN=/{print length($2)}' /etc/sandboxd/sandboxd.env
```

- The token must be 43 characters long.
- **From its first start the daemon removes results kept on Dom0** that are over
  30 days old, and then the oldest until 40 GiB are left. The results of failed
  runs exist only there. Move what is wanted, or set
  `SANDBOXD_KEPT_MAX_DAYS=0` and `SANDBOXD_KEPT_MAX_MIB=0`
  (`automation/sandboxd.env.example`). On 2026-12-24 the directory was empty.

Then as in [18-deploy-with-makefile.md](18-deploy-with-makefile.md) section 5:
pull with the submodules, copy `/etc/sandboxd/sandboxd.env` aside,
`make sandboxd`, start the daemon. New in that target:

- libvmi and DRAKVUF are built and installed. They go together: the new DRAKVUF
  with the old libvmi leaves the clone's memory limit lifted (record 04).
- `/etc/lvm/lvmlocal.conf` gets an allowlist in place of the denylist. Only
  whole disks and the golden Ubuntu's partitions are read. If `vg-root` is not
  found with it the target puts the old file back and stops.
- `conntrack` is installed.
- Every VLAN gets a tor of its own (`drakvuf-tor@.service`, 256 MiB each), and the
  one tor of before is stopped and disabled. Stop the daemon first: a `tor` job
  that runs meanwhile loses its connections. The daemon starts the tors, not
  this target. Their first start downloads the directory, so give them a few
  minutes before the first `tor` job.

The network rule against forged addresses is set by `network-setup.sh`, which
the daemon runs at its start.

```bash
# DOM0 (Xen), as root. Read-only, after the daemon's start
lvmconfig devices/global_filter; vgs vg-root; command -v conntrack; systemctl show 'drakvuf-tor@*' -p Id -p ActiveState -p MemoryMax; systemctl is-active tor@default; journalctl -u 'drakvuf-tor@*' --no-pager | grep -c 'died: Caught'; iptables -t raw -S PREROUTING; ls -la /usr/local/bin/drakvuf /usr/local/lib/libvmi.so.0.0.15; journalctl -u sandboxd -n 30 --no-pager
```

Expect the list that ends in `"r|.*|"`, `vg-root`, a path,
one block with `ActiveState=active` and `MemoryMax=268435456` for each VLAN
(three with `SANDBOXD_MAX_CLONES=3`), `inactive`, `0` (tor no longer dies of
sandboxd's own check, TROUBLESHOOTING "tor dies with signal 11"), one rule with
`rpfilter --invert -j DROP`, and today's date on both files.

## 3. The platform VM

`make web_sandbox`, which writes the unit again (three uvicorn options and
`LimitNOFILE=8192`) and installs the object store's front with its new refusal.
Not part of it: authenticator enrolments that were begun and never confirmed.
They could be started without the password before:

```sql
UPDATE tenant_credentials SET totp_secret = NULL WHERE totp_confirmed_at IS NULL;
```

**Purge the site's cache at Cloudflare once.** The answers with a ZIP said
nothing about caching until now, and the edge treated them as cacheable
(`cf-cache-status: MISS` on 2026-12-24). They now say `private, no-store`.

```bash
# PLATFORM VM, as root. Read-only
systemctl cat sandbox-api | grep -E 'loop|http |ws-max|LimitNOFILE'; systemctl is-active sandbox-api; grep -c 'if (\$args' /etc/nginx/conf.d/objects.conf
```

**Is the new code running?** On 2026-12-25 it was not: `make web_sandbox` did not
restart a running `sandbox-api` (it does since that day), so the files were new
and the process was the one of 2026-12-23. The unit's text does not show that;
the process does:

```bash
# PLATFORM VM, as root. Read-only
P=$(systemctl show sandbox-api -p MainPID --value); ps -o lstart= -p $P; tr '\0' ' ' < /proc/$P/cmdline; echo; grep 'open files' /proc/$P/limits
```

Expect a start after the deployment, `--loop sandbox_platform.server:new_loop`
and a limit of 8192. Otherwise `systemctl restart sandbox-api`.

## 4. One job of each kind

One Ubuntu and one Windows job through the website. In each report:

- the process dumps carry the sample's processes;
- "This report is not complete" appears above the tabs only when a limit was reached;
- `cf-cache-status` of a ZIP download is `BYPASS` or `DYNAMIC` from the first
  request on.

## 5. What behaves differently

- A clone's Dom0 connections end with its job, and in `tor` and `simulated` mode
  a clone has at most 128 at a time and 50 new ones a second.
- A `tor` job's tor is restarted after it. One whose VLAN's tor cannot be
  restarted runs without network, and its page says so.
- A run is ended, and analysed, at 12 GiB of trace or 24 GiB in all; no job is
  taken with less than 24 GiB free on Dom0, or less than 100 GiB in the thin pool
  the clones share with the platform (a run is ended at 50 GiB).
- `cape_results.json` holds at most 20,000 entries of any list. The timeline has
  every event.
- A process the sample took over is reported from that moment on, not with what
  it did before.
- A Windows process's command line is the one it ran with, read from the process.
  Where its creator claimed another, or replaced it before the process ran, the
  page shows that beside it. Traces of the older engine give the report they
  gave before.
- A file the sample has the BITS service fetch, through COM as well, is the
  sample's: its URL has the sample's PID and `BITS` as the service.
- The engine keeps LibVMI's lock while it reads a UDP datagram a Windows guest
  sends. It lost it there before, which can end the engine in the middle of a
  run (`drakvuf exited -11` in the notes of a job that says completed).
- Only the owner of a job can cancel it or use its console.
- A request body over 64 KiB is refused with 413 (a worker's over 4 MiB). Samples
  and results are not affected: they go to the object store.
- One tenant can have 20 GiB of samples that never ran.
- `create_user.py --set-password` stops when a Telegram account is linked, until
  it is told what to do with it.
