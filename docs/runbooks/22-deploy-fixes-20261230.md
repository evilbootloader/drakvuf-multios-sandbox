# 22. Deploy the fixes of the audit of 2026-12-29 and 30

> **Status: EXECUTED on 2026-12-30**, by the operator, on Dom0 and on the
> platform VM, from 20:39 UTC on. Both run `a84c686` since. The output is as it
> was pasted, cut only where `[…]` says so. §6, the way back, was not needed: it
> is a **Candidate**.

**What it brings.** The fixes for the findings of the audit (`git log
8af9d3689..`), in four repositories: libvmi, DRAKVUF, the signatures
(`cape-community`) and this one. The platform and Dom0 both change. No request
between them has another form, so the order below is only what the Makefile needs.
Upload URLs are longer now, with a ticket for nginx in them, but Dom0 and the
browser post to the URL the API gives them: Dom0 works with the new platform
before its own update and after it. **On the platform itself the API and nginx
change together**: with one of them new and the other old, every upload is
refused with 403.

| | Before | After this |
|---|---|---|
| Platform VM | `623d146`, now `8af9d3689`, migration `0021` | `a84c686`, migration `0024` |
| Dom0, checkout | `b74cc95`, now `e56dfe128` | `a84c686` |
| Dom0, engine | `v1.1-b8d1f29`, libvmi `63cb128` | `v1.1-09089c4`, libvmi `9602723` |
| Dom0, signatures | `bc37054d` | `63973afb` |

**The history of this repository was rewritten on 2026-12-30** to take one file out,
so commits since 2026-09-01 have other IDs (`docs/commit-ids.md`). Both hosts were
on an old one. Step 3 takes Dom0 over; the platform follows by itself, because
`make web_sandbox` checks out a commit by its ID.

## 1. Push, innermost first

GitHub's `master` and `stable` have to be the rewritten ones before anything new
is pushed. If this prints anything but `ok history`, stop:

```bash
# DEV CONTAINER, repository root
git fetch -q origin && git merge-base --is-ancestor origin/master master && git merge-base --is-ancestor 8af9d3689 origin/master && echo "ok history"
```

After the security review of all four ranges ([CONTRIBUTING.md](../../CONTRIBUTING.md),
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
root@dom0:~# pgrep -af 'sandboxd[.]daemon' ; xl list          # no daemon, and only Domain-0 and platform
Name                                        ID   Mem VCPUs	State	Time(s)
Domain-0                                     0  8192     6     r-----  155114.8
platform                                     1  4096     4     -b----    3562.7
root@dom0:~# B=/root/before-20261230; mkdir -p $B && cp -a /usr/local/bin/drakvuf /usr/local/bin/injector /usr/local/lib/libvmi.so.0.0.15 /etc/sandboxd/sandboxd.env /etc/lvm/lvmlocal.conf /etc/fakenet.ini /etc/systemd/system/fakenet.service /etc/systemd/system/drakvuf-tor@.service /etc/tor/drakvuf.torrc $B/ && ls -la $B
total 7604
drwxr-xr-x  2 root root    4096 Dec 30 20:39 .
drwx------ 24 root root   12288 Dec 30 20:39 ..
-rwxr-xr-x  1 root root 5312136 Dec 28 17:15 drakvuf
-rw-r--r--  1 root root    5341 Dec 28 17:15 drakvuf-tor@.service
-rw-r--r--  1 root root    6259 Dec 28 17:15 drakvuf.torrc
-rw-r--r--  1 root root   18236 Dec 28 17:15 fakenet.ini
-rw-r--r--  1 root root    7538 Dec 28 17:15 fakenet.service
-rwxr-xr-x  1 root root  549560 Dec 28 17:15 injector
-rwxr-xr-x  1 root root 1844792 Dec 28 17:14 libvmi.so.0.0.15
-rw-r--r--  1 root root    3879 Dec 24 18:09 lvmlocal.conf
-rw-------  1 root root    7132 Dec 28 17:15 sandboxd.env
root@dom0:~# ssh 192.168.1.13
The authenticity of host '192.168.1.13 (192.168.1.13)' can't be established.
ED25519 key fingerprint is SHA256:zPsNRMko/6l9HQ0u1mnni8Pp8k1HRyXIwckLW7iwBVk.
This key is not known by any other names.
Are you sure you want to continue connecting (yes/no/[fingerprint])? yes^C
root@dom0:~# ssh 192.168.1.12
Linux platform 6.12.107+deb13-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.12.107-1 (2026-08-29) x86_64

The programs included with the Debian GNU/Linux system are free software;
the exact distribution terms for each program are described in the
individual files in /usr/share/doc/*/copyright.

Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent
permitted by applicable law.
Last login: Tue Dec 29 20:04:27 2026 from 192.168.1.6
root@platform:~# sudo -u postgres pg_dump -Fc sandbox_platform > /var/backups/sandbox_platform-pre-0022-$(date +%F).dump && ls -la /var/backups/*pre-0022*
-rw-r--r-- 1 root root 4779385 Dec 30 20:39 /var/backups/sandbox_platform-pre-0022-2026-12-30.dump
root@platform:~# cp -a /etc/sandbox_platform/api.env /root/api.env.before-20261230
root@platform:~# mkdir -p /root/before-20261230 && cp -a /etc/nginx/conf.d/objects.conf /etc/nginx/conf.d/web-front.conf /root/before-20261230/ && ls -la /root/before-20261230
total 24
drwxr-xr-x 2 root root 4096 Dec 30 20:40 .
drwx------ 7 root root 4096 Dec 30 20:40 ..
-rw-r--r-- 1 root root 7645 Dec 28 12:33 objects.conf
-rw-r--r-- 1 root root 4362 Dec 28 12:33 web-front.conf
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
root@dom0:~# cd /root/drakvuf-multios-sandbox && git fetch origin && [ "$(git rev-parse --short=7 HEAD)" = b74cc95 ] && git checkout -B master e56dfe128
remote: Enumerating objects: 7186, done.
remote: Counting objects: 100% (7169/7169), done.
remote: Compressing objects: 100% (1643/1643), done.
remote: Total 7186 (delta 5551), reused 7124 (delta 5506), pack-reused 17 (from 1)
Receiving objects: 100% (7186/7186), 4.57 MiB | 20.18 MiB/s, done.
Resolving deltas: 100% (5554/5554), completed with 56 local objects.
From https://github.com/evilbootloader/drakvuf-multios-sandbox
 + b74cc95...a84c686 master     -> origin/master  (forced update)
 + 6a016a0...8ce474f stable     -> origin/stable  (forced update)
Fetching submodule drakvuf
From https://github.com/evilbootloader/drakvuf
   b8d1f29c..09089c4c  develop    -> origin/develop
Fetching submodule drakvuf/libvmi
From https://github.com/evilbootloader/libvmi
   63cb128..9602723  stable     -> origin/stable
Fetching submodule sandboxd/data/cape-community
From https://github.com/evilbootloader/community
   bc37054d..63973afb  stable     -> origin/stable
M	drakvuf
M	misc/xen-vms/ubuntu.cfg
M	misc/xen-vms/ubuntu_sandbox.cfg
M	misc/xen-vms/windows.cfg
M	misc/xen-vms/windows_sandbox.cfg
Reset branch 'master'
Your branch is behind 'origin/master' by 465 commits, and can be fast-forwarded.
  (use "git pull" to update your local branch)
root@dom0:~/drakvuf-multios-sandbox# git pull --ff-only && git log --oneline -1
Updating e56dfe1..a84c686
Fast-forward
[… 520 lines, the files the pull changed …]
 520 files changed, 38164 insertions(+), 5471 deletions(-)
[… 237 lines, the files the pull changed …]
a84c686 (HEAD -> master, origin/master, origin/HEAD) The push hook leaves an audit's downloads out, and finds a private key block
root@dom0:~/drakvuf-multios-sandbox# git status --short          # the four .cfg of misc/xen-vms are still modified: never check them out
 M drakvuf
 M misc/xen-vms/ubuntu.cfg
 M misc/xen-vms/ubuntu_sandbox.cfg
 M misc/xen-vms/windows.cfg
 M misc/xen-vms/windows_sandbox.cfg
 M sandboxd/data/cape-community
?? gpu-flash-chip-order.bin
?? misc/xen-vms/windows_sandbox.cfg.orig
?? profiles/hooks-dotnet.txt
?? scripts/pci_attach.sh
?? scripts/reset_gpu.sh
root@dom0:~/drakvuf-multios-sandbox# ssh root@192.168.1.12 'systemctl stop sandbox-api' ; make web_sandbox 2>&1 | tee /root/make-web-$(date +%Y%m%d-%H%M).log | tail -40
   `403 403`: nginx answers with an HTML page, so there is no S3 error code. An S3-CODED 403 here means the store refused it and the front did not, which is a weaker posture -- so it is reported rather than accepted.
  ok    CopyObject                                           403 403
  ok    ListObjectsV2                                        403 403
  ok    ListBuckets                                          403 403
  ok    DeleteObject                                         403 403
  ok    DeleteObjects                                        403 403
  ok    PutBucketCors                                        403 403
  ok    a PUT carrying x-amz-copy-source (CVE-2026-97731's shape) 403
  ok    POST ?delete (multi-object delete)                   403
  ok    POST ?%64elete= (the same, percent-encoded)          403 from the front
  ok    POST ?uploads (multipart init)                       403
  ok    GET / (ListBuckets, unsigned)                        403
  ok    GET /minio/health/live (gone with MinIO)             403

== the same key straight at Garage -- what the front is holding back
  ok    ListObjectsV2 direct                                 allowed
  ok    CopyObject direct                                    allowed
  ok    DeleteObject direct                                  allowed
  ok    PutBucketCors direct (needs owner)                   403 AccessDenied

   These four are EXPECTED, and they are the residual risk of DECISION A2
   written down: api-policy.json withheld list, copy and delete from the
   CREDENTIAL, where the front withholds them from the PATH. Equivalent for
   anything arriving over TLS; not equivalent for code already running on the
   platform DomU, which can reach Garage's loopback listener and then list,
   copy and delete the whole bucket with the API's own key.

   On this store, a platform compromise is a bucket compromise. Under MinIO it
   was a bucket READ compromise at worst. That is why Garage binds loopback
   only and why provision.sh's owner key is ephemeral.

probe removed: probe/conformance-91828e74-f707-449e-b75a-8a137ee2e1b4.bin

38 ok, 0 unexpected, 0 skipped
https://sandbox.evilbootloader.com/healthz: 200
https://sandbox.evilbootloader.com/api/v1/worker/claim: 404
https://sandbox.evilbootloader.com/analysis: 403
database: postgresql:///sandbox_platform
worker 'dom0-1' already exists; pass --rotate to replace its credential (the old one stops working at once)
worker dom0-1 exists already; make sandboxd rotates its token
root@dom0:~/drakvuf-multios-sandbox# ssh 192.168.1.12
Linux platform 6.12.107+deb13-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.12.107-1 (2026-08-29) x86_64

The programs included with the Debian GNU/Linux system are free software;
the exact distribution terms for each program are described in the
individual files in /usr/share/doc/*/copyright.

Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent
permitted by applicable law.
Last login: Wed Dec 30 20:39:57 2026 from 192.168.1.6
root@platform:~# # PLATFORM DOMU, as root. Read-only
sudo -u platform git -C /opt/platform/src log --oneline -1; systemctl is-active sandbox-api nginx garage; sudo -u postgres psql -At sandbox_platform -c 'select max(filename) from schema_migrations'; journalctl -u sandbox-api -n 20 --no-pager; grep -E '^REGISTRATION_OPEN=' /etc/sandbox_platform/api.env
stat -c '%a %U %n' /etc/nginx/upload-ticket.conf; systemctl show garage -p MemoryMax -p MemorySwapMax -p NRestarts
a84c686 (HEAD, origin/master, origin/HEAD) The push hook leaves an audit's downloads out, and finds a private key block
active
active
active
0024_totp_enrolment_codes.sql
Dec 29 09:06:50 platform python[3345]: INFO:     192.168.1.12:52330 - "GET /ui/jobs?verdict=Suspicious HTTP/1.1" 200 OK
Dec 29 09:06:50 platform python[3345]: INFO:     192.168.1.12:52342 - "GET /ui/jobs?verdict=Clean HTTP/1.1" 200 OK
Dec 29 09:06:51 platform python[3345]: INFO:     192.168.1.12:57304 - "GET /ui/jobs?verdict=Malicious HTTP/1.1" 200 OK
Dec 29 09:06:54 platform python[3345]: INFO:     192.168.1.12:57320 - "GET /ui/jobs?verdict=Suspicious HTTP/1.1" 200 OK
Dec 29 09:06:55 platform python[3345]: INFO:     192.168.1.12:57322 - "GET /ui/jobs?verdict=Clean HTTP/1.1" 200 OK
Dec 30 20:41:17 platform systemd[1]: Stopping sandbox-api.service - DRAKVUF sandbox platform API...
Dec 30 20:41:17 platform python[3345]: INFO:     Shutting down
Dec 30 20:41:18 platform python[3345]: INFO:     Waiting for application shutdown.
Dec 30 20:41:18 platform python[3345]: INFO:     Application shutdown complete.
Dec 30 20:41:18 platform python[3345]: INFO:     Finished server process [3345]
Dec 30 20:41:18 platform systemd[1]: sandbox-api.service: Deactivated successfully.
Dec 30 20:41:18 platform systemd[1]: Stopped sandbox-api.service - DRAKVUF sandbox platform API.
Dec 30 20:41:18 platform systemd[1]: sandbox-api.service: Consumed 16min 4.420s CPU time, 558.3M memory peak.
Dec 30 20:41:36 platform systemd[1]: Started sandbox-api.service - DRAKVUF sandbox platform API.
Dec 30 20:41:37 platform python[30527]: INFO:     Started server process [30527]
Dec 30 20:41:37 platform python[30527]: INFO:     Waiting for application startup.
Dec 30 20:41:37 platform python[30527]: Telegram disabled: signup and password reset will not work
Dec 30 20:41:37 platform python[30527]: INFO:     Application startup complete.
Dec 30 20:41:37 platform python[30527]: INFO:     Uvicorn running on https://192.168.1.12:8000 (Press CTRL+C to quit)
Dec 30 20:41:37 platform python[30527]: INFO:     192.168.1.12:43184 - "GET /healthz HTTP/1.1" 200 OK
REGISTRATION_OPEN=0
640 root /etc/nginx/upload-ticket.conf
NRestarts=0
MemoryMax=1073741824
MemorySwapMax=0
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
alone.

**It stopped once here**, at volatility3, where the run before it had left its own
patch; the output has the way round it. Since the same day the target takes that
patch out by itself, so it can be run again
([TROUBLESHOOTING.md](../TROUBLESHOOTING.md), "`make sandboxd` stops at volatility3").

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
root@dom0:~/drakvuf-multios-sandbox# cd /root/drakvuf-multios-sandbox && make sandboxd 2>&1 | tee /root/make-sandboxd-$(date +%Y%m%d-%H%M).log | tail -40
Installing libvmi, drakvuf and sandboxd orquestrator
1
Synchronizing submodule url for 'drakvuf'
Synchronizing submodule url for 'sandboxd/data/capa-rules'
Synchronizing submodule url for 'sandboxd/data/cape-community'
Synchronizing submodule url for 'sandboxd/data/falco-rules'
Synchronizing submodule url for 'sandboxd/data/protections-artifacts'
Submodule path 'drakvuf': checked out '09089c4c230112bcb01062898d7c5a46d37a4a65'
Submodule path 'sandboxd/data/cape-community': checked out '63973afb6c2ed1d4c84d49e1c90ccc1c7a951e73'
Synchronizing submodule url for 'dwarf2json'
Synchronizing submodule url for 'libvmi'
Synchronizing submodule url for 'volatility3'
Synchronizing submodule url for 'xen'
Submodule path 'libvmi': checked out '96027236b000b10c7a57a10c8711c49802db3217'
error: Your local changes to the following files would be overwritten by checkout:
	volatility3/framework/symbols/windows/pdbconv.py
Please commit your changes or stash them before you switch branches.
Aborting
fatal: Unable to checkout 'b365941f59f4f55843f21bf43ec0e9b7badf0dfc' in submodule path 'volatility3'
make: *** [Makefile:554: sandboxd] Error 1
root@dom0:~/drakvuf-multios-sandbox# cd drakvuf/volatility3/
root@dom0:~/drakvuf-multios-sandbox/drakvuf/volatility3# git checkout volatility3/framework/symbols/windows/pdbconv.py
Updated 1 path from the index
root@dom0:~/drakvuf-multios-sandbox/drakvuf/volatility3# cd /root/drakvuf-multios-sandbox && make sandboxd 2>&1 | tee /root/make-sandboxd-$(date +%Y%m%d-%H%M).log | tail -40
Requirement already satisfied: pefile==2024.8.26 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 397)) (2024.8.26)
Requirement already satisfied: pip==26.3 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 405)) (26.3)
Requirement already satisfied: platformdirs==4.13.3 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 409)) (4.13.3)
Requirement already satisfied: prompt-toolkit==3.0.53 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 415)) (3.0.53)
Requirement already satisfied: protobuf==7.36.2 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 421)) (7.36.2)
Requirement already satisfied: pyasn1==0.6.4 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 433)) (0.6.4)
Requirement already satisfied: pyasn1-modules==0.4.2 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 440)) (0.4.2)
Requirement already satisfied: pycparser==3.11 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 446)) (3.11)
Requirement already satisfied: pycryptodome==4.2.0 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 452)) (4.2.0)
Requirement already satisfied: pydantic==2.13.4 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 481)) (2.13.4)
Requirement already satisfied: pydantic-core==2.46.4 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 489)) (2.46.4)
Requirement already satisfied: pydantic-settings==2.15.0 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 613)) (2.15.0)
Requirement already satisfied: pyelftools==0.33 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 617)) (0.33)
Requirement already satisfied: pygments==2.21.0 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 623)) (2.21.0)
Requirement already satisfied: python-dotenv==1.2.4 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 629)) (1.2.4)
Requirement already satisfied: python-flirt==0.10.0 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 635)) (0.10.0)
Requirement already satisfied: pyyaml==6.0.3 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 690)) (6.0.3)
Requirement already satisfied: questionary==2.1.1 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 767)) (2.1.1)
Requirement already satisfied: rich==15.0.0 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 773)) (15.0.0)
Requirement already satisfied: rich-click==1.9.9 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 781)) (1.9.9)
Requirement already satisfied: ruamel-yaml==0.19.1 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 787)) (0.19.1)
Requirement already satisfied: semantic-version==2.10.0 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 793)) (2.10.0)
Requirement already satisfied: six==1.17.0 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 799)) (1.17.0)
Requirement already satisfied: sortedcontainers==2.4.0 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 805)) (2.4.0)
Requirement already satisfied: tenacity==9.2.1 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 811)) (9.2.1)
Requirement already satisfied: typing-extensions==4.16.0 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 817)) (4.16.0)
Requirement already satisfied: typing-inspection==0.4.4 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 827)) (0.4.4)
Requirement already satisfied: viv-utils==0.8.1 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 834)) (0.8.1)
Requirement already satisfied: vivisect==1.3.2 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 839)) (1.3.2)
Requirement already satisfied: wcwidth==0.9.2 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 846)) (0.9.2)
Requirement already satisfied: websockets==16.1.1 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 879)) (16.1.1)
Requirement already satisfied: xmltodict==1.0.4 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 990)) (1.0.4)
Requirement already satisfied: yara-x==1.21.0 in ./.venv-sandboxd/lib/python3.12/site-packages (from -r sandboxd/requirements.txt (line 996)) (1.21.0)

[notice] A new release of pip is available: 26.3 -> 26.3.1
[notice] To update, run: /root/drakvuf-multios-sandbox/.venv-sandboxd/bin/python3 -m pip install --upgrade pip
  LVM configuration valid.
global_filter=["a|^/dev/(sd|hd|vd|xvd|nvme|mmcblk)[^/]*$|","a|^/dev/mapper/vg--root-ubuntu[0-9]+$|","r|.*|"]
update-initramfs: Generating /boot/initrd.img-6.8.0-163-generic
sandboxd is installed. Before its FIRST start on this host: run the evasion tests, or turn rdtsc-poc off knowing what then detects the sandbox. README.md, "Before the first start"
root@dom0:~/drakvuf-multios-sandbox# /usr/local/bin/drakvuf -h 2>&1 | grep -m1 -o 'v1[^ ]*'            # v1.1-09089c4...
v1.1-09089c4c
root@dom0:~/drakvuf-multios-sandbox# git submodule status | cut -c1-90                                 # no line begins with +
 09089c4c230112bcb01062898d7c5a46d37a4a65 drakvuf (remotes/origin/develop)
 42cbfd4da94b9b9f305451242ce7444865c54840 sandboxd/data/capa-rules (v10.0.0-2-g42cbfd4d)
 63973afb6c2ed1d4c84d49e1c90ccc1c7a951e73 sandboxd/data/cape-community (remotes/origin/sta
 80880bd59906ee9619dedc6cd60f6603252052f6 sandboxd/data/falco-rules (falco-rules-5.2.0)
 955723319e62a7e4095d256355b095a7594ff48c sandboxd/data/protections-artifacts (heads/main)
root@dom0:~/drakvuf-multios-sandbox# vgs vg-root && lvs vg-root | wc -l                                # found with the new filter, as many volumes as before
  VG      #PV #LV #SN Attr   VSize  VFree  
  vg-root   1  15   0 wz--n- <1.82t <48.30g
16
root@dom0:~/drakvuf-multios-sandbox# systemctl is-active fakenet drakvuf-egress.target drakvuf-tor@1
active
active
active
root@dom0:~/drakvuf-multios-sandbox# iptables -w 5 -S DRAKVUF_TOR_PORTS | grep -c -- '-j DROP'          # 4
4
root@dom0:~/drakvuf-multios-sandbox# lsinitramfs /boot/initrd.img-$(uname -r) | grep mdadm.conf.d/drakvuf.conf
etc/mdadm/mdadm.conf.d/drakvuf.conf
root@dom0:~/drakvuf-multios-sandbox# diff <(cut -d= -f1 /root/before-20261230/sandboxd.env | sort) <(cut -d= -f1 /etc/sandboxd/sandboxd.env | sort) && echo "the same settings"
40c40
< # A TEMPLATE. `make sandboxd` fills in REDACTED
---
> # A TEMPLATE. `make sandboxd` fills in REDACTED
47a48
> # MiB one drakvuf or injector may allocate (RLIMIT_DATA), the guest's own pages
81a83
> # in sandboxd/config.py. 0 removes the limit.
82a85
> # is no room for the next one.
86a90
> # not counted. Over it the trace ends early and the job says so -- ENGINE_MAX_MIB
88a93
> # once an hour; and, unless SANDBOXD_KEEP_RESULTS
92c97
< # removed oldest first past this total and this age, at start and after a job.
---
> # removed oldest first past this total and this age, at start, after a job and
105a111
> #SANDBOXD_ENGINE_MAX_MIB
```

## 5. Verify

1. Sign in, with the second factor where one is on.
2. One job for Ubuntu and one for Windows, each to `completed`, with its report
   open: the process tree has the sample, a screenshot shows the desktop, and the
   notes have no `drakvuf exited`.
3. One Windows job with egress `simulated` and one with `tor`: FakeNet's unit and
   its patches changed, and no clone had used `tor` with these fixes before. If the
   `tor` job shows no connection at all while `drakvuf-tor@N` runs, the new rules
   stop the clones: `iptables -w 5 -D INPUT -j DRAKVUF_TOR_PORTS` takes them out.
4. `lvs vg-root` after them: no clone is left.

```
All jobs worked
```

Read afterwards from the platform's database, 21:08 UTC. Every clone was removed
(`cleanup_status` `clean`). The first four were submitted within a minute:

| Submitted | Job | State | Notes |
|---|---|---|---|
| 20:49 | Ubuntu, offline | completed | none that matters |
| 20:49 | Windows, offline | completed | none that matters |
| 20:49 | Windows, `simulated` | completed | none that matters |
| 20:50 | Windows, `tor` | completed | **`drakvuf exited 7`: the plugins were not done in the time they have after the trace, so its last files and memory dumps may be missing.** 807 KB of traffic: the new rules let a clone through |
| 21:04 | Ubuntu, `tor` | cancelled | none that matters |

The binaries on Dom0 are of 21:04, from one more run of `make sandboxd` whose
output is not here. The tors' ports, tried from the platform VM, which is on the
same LAN, at 21:13 UTC: 19001, 19002 and 19501 gave no answer, 22 did, and
`DRAKVUF_TOR_PORTS` had dropped 12 packets.

**Scores are not those of before.** Many signatures could not match until now, and
many that matched harmless programs no longer do. Compare no old report with a new
one by its score. A finished job keeps the report it has.

## 6. Back

**The platform** goes back with its dump, because the code of `8af9d3689` was not
tried on the new schema. Jobs submitted after the dump are lost. nginx goes back
with it: the older API gives out URLs without a ticket, which the new
`objects.conf` refuses. Root's shell opens the dump (`<`), because `postgres` cannot
where only root may read it.

```bash
# PLATFORM DOMU, as root
systemctl stop sandbox-api && sudo -u platform git -C /opt/platform/src checkout --quiet --detach 8af9d3689 && sudo -u postgres pg_restore --clean --if-exists -d sandbox_platform < /var/backups/sandbox_platform-pre-0022-<date>.dump && cp -a /root/before-20261230/objects.conf /root/before-20261230/web-front.conf /etc/nginx/conf.d/ && nginx -t && systemctl reload nginx && systemctl start sandbox-api
```

**Dom0's** engine goes back with the copies, and the Python and the signatures with
the checkout. The four modified `.cfg` stay as they are, because no commit in
between touches them. **The worker token goes back with the platform's dump**: with
the new one `sandboxd` then gets 401, so put the `WORKER_TOKEN=` line of
`$B/sandboxd.env` into `/etc/sandboxd/sandboxd.env`. Only if the platform stays as it
is does the new token stay.

```bash
# DOM0 (Xen), as root, with sandboxd stopped
B=/root/before-20261230; cd /root/drakvuf-multios-sandbox && git checkout --detach e56dfe128 && git submodule update --init sandboxd/data/cape-community && install -m 755 $B/drakvuf $B/injector /usr/local/bin/ && install -m 755 $B/libvmi.so.0.0.15 /usr/local/lib/ && ldconfig && /usr/local/bin/drakvuf -h 2>&1 | grep -m1 -o 'v1[^ ]*'
```

`git checkout master` brings the checkout forward again.
