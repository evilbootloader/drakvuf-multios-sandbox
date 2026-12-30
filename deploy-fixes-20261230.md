# Deploy the fixes of the audit of 2026-12-29 and 30

Written before the deployment, so every command here is a **Candidate** and the
evidence blocks are empty. What the hosts run today was read from them on
2026-12-30. It moves to `docs/runbooks/` when the blocks are filled.

**What it brings.** The fixes for the findings of the audit (`git log
8af9d3689..`), in four repositories: libvmi, DRAKVUF, the signatures
(`cape-community`) and this one. The platform and Dom0 both change. No request
between them has another form, so the order below is only what the Makefile needs.
Upload URLs are longer now, with a ticket for nginx in them, but Dom0 and the
browser post to the URL the API gives them: Dom0 works with the new platform
before its own update and after it. **On the platform itself the API and nginx
change together**: with one of them new and the other old, every upload is
refused with 403.

| | Runs on 2026-12-30 | After this |
|---|---|---|
| Platform VM | `623d146`, now `8af9d3689`, migration `0021` | the pushed commit, migration `0024` |
| Dom0, checkout | `b74cc95`, now `e56dfe128` | the pushed commit |
| Dom0, engine | `v1.1-b8d1f29`, libvmi `63cb128` | `v1.1-09089c4`, libvmi `9602723` |
| Dom0, signatures | `bc37054d` | this repository's pin |

**The history of this repository was rewritten on 2026-12-30** to take one file out,
so commits since 2026-09-01 have other IDs (`docs/commit-ids.md`). Both hosts are
on an old one. Step 3 takes Dom0 over; the platform follows by itself, because
`make web_sandbox` checks out a commit by its ID.

## 1. Push, innermost first

GitHub's `master` and `stable` have to be the rewritten ones before anything new
is pushed. If this prints anything but `ok history`, stop:

```bash
# DEV CONTAINER, repository root
git fetch -q origin && git merge-base --is-ancestor origin/master master && git merge-base --is-ancestor 8af9d3689 origin/master && echo "ok history"
```

After the security review of all four ranges ([CONTRIBUTING.md](CONTRIBUTING.md),
"Security review gate"). Each pin has to be on its remote before the repository
around it names it.

```bash
# DEV CONTAINER, repository root, as the owner
git -C drakvuf/libvmi push origin stable
git -C drakvuf push origin develop
git -C sandboxd/data/cape-community push origin stable
git push origin master
```

Then each pin has to be found on its remote. Three times `ok`:

```bash
# DEV CONTAINER, repository root
for s in drakvuf sandboxd/data/cape-community; do git -C $s fetch -q origin; git -C $s branch -r --contains "$(git rev-parse HEAD:$s)" | grep -q origin/ && echo "ok $s" || echo "NOT PUSHED: $s"; done
git -C drakvuf/libvmi fetch -q origin; git -C drakvuf/libvmi branch -r --contains "$(git -C drakvuf rev-parse HEAD:libvmi)" | grep -q origin/ && echo "ok libvmi" || echo "NOT PUSHED: libvmi"
```

## 2. Before anything is changed

With no job queued or running and `sandboxd` stopped in its own terminal:

```bash
# DOM0 (Xen), as root
pgrep -af 'sandboxd[.]daemon' ; xl list          # no daemon, and only Domain-0 and platform
B=/root/before-20261230; mkdir -p $B && cp -a /usr/local/bin/drakvuf /usr/local/bin/injector /usr/local/lib/libvmi.so.0.0.15 /etc/sandboxd/sandboxd.env /etc/lvm/lvmlocal.conf /etc/fakenet.ini /etc/systemd/system/fakenet.service /etc/systemd/system/drakvuf-tor@.service /etc/tor/drakvuf.torrc $B/ && ls -la $B
```

```bash
# PLATFORM DOMU, as root. The dump is the only way back past a migration
sudo -u postgres pg_dump -Fc sandbox_platform > /var/backups/sandbox_platform-pre-0022-$(date +%F).dump && ls -la /var/backups/*pre-0022*
cp -a /etc/sandbox_platform/api.env /root/api.env.before-20261230
mkdir -p /root/before-20261230 && cp -a /etc/nginx/conf.d/objects.conf /etc/nginx/conf.d/web-front.conf /root/before-20261230/ && ls -la /root/before-20261230
```

```
EVIDENCE 2
```

## 3. The platform

`make web_sandbox` and not the short way by hand: the range changes nginx
(`automation/web-front.conf`, `platform/garage/objects.conf`), which only the
target installs. It checks out Dom0's own `HEAD` on the platform, so Dom0 pulls
first. It does not stop the API before it migrates, so that is done here.

```bash
# DOM0 (Xen), as root
# Once: from the old b74cc95 to e56dfe128, the same commit in the rewritten history. The modified .cfg stay
cd /root/drakvuf-multios-sandbox && git fetch origin && [ "$(git rev-parse --short=7 HEAD)" = b74cc95 ] && git checkout -B master e56dfe128
git pull --ff-only && git log --oneline -1
git status --short          # the four .cfg of misc/xen-vms are still modified: never check them out
ssh root@192.168.1.12 'systemctl stop sandbox-api' ; make web_sandbox 2>&1 | tee /root/make-web-$(date +%Y%m%d-%H%M).log | tail -40
```

Between the API's restart and nginx's, some seconds of the same run, uploads are
refused; no job is running then. `conformance.py`, near the end of the output,
has a new section, `an upload's ticket`, with five times `ok`, and no `FAIL`
anywhere. If the target stops before that, run it again before anybody submits.

The three migrations only add columns, an index and one more allowed value.
No setting has to be added to `api.env`: each new one has a default. **Leave
`TELEGRAM_BOT_TOKEN` empty and `REGISTRATION_OPEN=0`**: a token also starts the
bot, password resets by Telegram, and a Telegram code for turning two-factor on.

```bash
# PLATFORM DOMU, as root. Read-only
sudo -u platform git -C /opt/platform/src log --oneline -1; systemctl is-active sandbox-api nginx garage; sudo -u postgres psql -At sandbox_platform -c 'select max(filename) from schema_migrations'; journalctl -u sandbox-api -n 20 --no-pager; grep -E '^REGISTRATION_OPEN=' /etc/sandbox_platform/api.env
stat -c '%a %U %n' /etc/nginx/upload-ticket.conf; systemctl show garage -p MemoryMax -p MemorySwapMax -p NRestarts
```

It should say the commit, three times `active`, `0024_totp_enrolment_codes.sql`,
`REGISTRATION_OPEN=0`, `640 root /etc/nginx/upload-ticket.conf`, and for the
store `MemoryMax=1073741824`, `MemorySwapMax=0`, `NRestarts=0`.

```
EVIDENCE 3
```

## 4. Dom0

```bash
# DOM0 (Xen), as root
cd /root/drakvuf-multios-sandbox && make sandboxd 2>&1 | tee /root/make-sandboxd-$(date +%Y%m%d-%H%M).log | tail -40
```

It builds and installs libvmi and DRAKVUF, installs FakeNet again with more
patches and a stricter unit, replaces the LVM filter's block, rotates this host's
worker token and writes `sandboxd.env` from its template (`docs/DEVELOPING.md`
section 6). A line added to that file by hand is in the copy of step 2 only.

It makes the analysis bridge `xenbr1` if there is none and leaves an existing one
alone, so it can be run again.

New in it: `mdadm` no longer makes an array of a clone's volume
(`automation/mdadm-dom0.conf`), which writes the initramfs again, and each tor's
ports are closed to the LAN before it starts (`automation/tor-ports.sh`). If the
output says `NOT protected: mdadm`, the host has settings of its own there and
nothing of it was changed.

```bash
# DOM0 (Xen), as root. Read-only
/usr/local/bin/drakvuf -h 2>&1 | grep -m1 -o 'v1[^ ]*'            # v1.1-09089c4...
git submodule status | cut -c1-90                                 # no line begins with +
vgs vg-root && lvs vg-root | wc -l                                # found with the new filter, as many volumes as before
systemctl is-active fakenet drakvuf-egress.target drakvuf-tor@1
iptables -w 5 -S DRAKVUF_TOR_PORTS | grep -c -- '-j DROP'          # 4
lsinitramfs /boot/initrd.img-$(uname -r) | grep mdadm.conf.d/drakvuf.conf
diff <(cut -d= -f1 /root/before-20261230/sandboxd.env | sort) <(cut -d= -f1 /etc/sandboxd/sandboxd.env | sort) && echo "the same settings"
```

**Do not restart Dom0 until `vgs vg-root` has found it**: its root is on that group.

Then start the daemon as in `docs/DEVELOPING.md` section 6. It sets the network
rules itself, and they are stricter now: a clone reaches neither the shared
address space (`100.64.0.0/10`, the tailnet's) nor the networks of the uplink.

```
EVIDENCE 4
```

## 5. Verify

1. Sign in, with the second factor where one is on.
2. One job for Ubuntu and one for Windows, each to `completed`, with its report
   open: the process tree has the sample, a screenshot shows the desktop, and the
   notes have no `drakvuf exited`.
3. One Windows job with egress `simulated` and one with `tor`: FakeNet's unit and
   its patches changed, and `tor` was not tried in a clone with these fixes. If the
   `tor` job shows no connection at all while `drakvuf-tor@N` runs, the new rules
   stop the clones: `iptables -w 5 -D INPUT -j DRAKVUF_TOR_PORTS` takes them out.
4. `lvs vg-root` after them: no clone is left.

```
EVIDENCE 5
```

**Scores are not those of before.** Many signatures could not match until now, and
many that matched harmless programs no longer do. Compare no old report with a new
one by its score. A finished job keeps the report it has.

## 6. Back

**The platform** goes back with its dump, because the code of `8af9d3689` was not
tried on the new schema. Jobs submitted after the dump are lost. nginx goes back
with it: the older API gives out URLs without a ticket, which the new
`objects.conf` refuses.

```bash
# PLATFORM DOMU, as root
systemctl stop sandbox-api && sudo -u platform git -C /opt/platform/src checkout --quiet --detach 8af9d3689 && sudo -u postgres pg_restore --clean --if-exists -d sandbox_platform /var/backups/sandbox_platform-pre-0022-<date>.dump && cp -a /root/before-20261230/objects.conf /root/before-20261230/web-front.conf /etc/nginx/conf.d/ && nginx -t && systemctl reload nginx && systemctl start sandbox-api
```

**Dom0's** engine goes back with the copies, and the Python and the signatures with
the checkout. The four modified `.cfg` stay as they are, because no commit in
between touches them. The worker token stays the new one.

```bash
# DOM0 (Xen), as root, with sandboxd stopped
B=/root/before-20261230; cd /root/drakvuf-multios-sandbox && git checkout --detach e56dfe128 && git submodule update --init sandboxd/data/cape-community && install -m 755 $B/drakvuf $B/injector /usr/local/bin/ && install -m 755 $B/libvmi.so.0.0.15 /usr/local/lib/ && ldconfig && /usr/local/bin/drakvuf -h 2>&1 | grep -m1 -o 'v1[^ ]*'
```

`git checkout master` brings the checkout forward again.
