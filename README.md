# DRAKVUF Multi-OS Sandbox

Automation for a DRAKVUF malware-analysis laboratory.

```
Xen Dom0 on bare metal + DRAKVUF/LibVMI
├── Ubuntu analysis guest        (HVM, disposable clone per sample)
├── Android/BlissOS analysis guest
├── Windows analysis guest
└── platform                     (PVH DomU: Postgres, Garage, the web API)
```

A sample is analysed under DRAKVUF inside a disposable clone of the guest for
its target OS, and the clone is destroyed afterwards. **There is one way in:**
a sample is uploaded through the web UI, queued in Postgres, and claimed by
`sandboxd` on Dom0, over TLS that authenticates the platform, with a token that
authenticates Dom0.

## Installing the lab

The install is `make`-driven and runs **as root on Dom0, from the checkout**.
`docs/runbooks/18-deploy-with-makefile.md` is the step-by-step, run top to
bottom on 2026-11-04 with every step's output: what each target does, what
its output looks like, and what to do when it refuses. This is the summary.
The `stable` branch of this repository, and of the `drakvuf` and `libvmi`
forks it pins, marks what that run deployed; `master` and the forks'
`develop` and `feature/vcpu-parallel-events` move ahead of it.

### What the host needs first

None of this is done by a target.

- **An Intel CPU with VT-x and EPT.** DRAKVUF's altp2m needs EPT, and the
  RDTSC compensation is VMX code. There is nothing to run on AMD.
- **RAM.** The boot line fixes Dom0 at 8192 MiB; the platform takes 4096 and
  each analysis guest 8192. The lab has 32 GiB. With 16, set smaller sizes
  before you start: "The host's size", below.
- **Ubuntu Server 24.04**, on bare metal.
- **LVM, laid out for the Makefile.** A volume group named **`vg-root`** (the
  name is hardcoded in every `lvcreate` and every guest config), root on a
  **thick** LV, `/boot` on a **plain partition** (GRUB multiboots Xen from it,
  and the evasion searches need `grub-reboot`, which cannot clear its one-shot
  entry on LVM), and the rest of the VG **left free**: `make web_vm` creates the
  thin pool from 90 % of it. `lvm2`, `thin-provisioning-tools` and
  `lvm2-monitor` enabled, autoextend configured. Runbook 12 §B0 has the layout
  this host was built with.
- **Two bridges.** `xenbr0`, a Linux bridge carrying the uplink NIC with Dom0's
  address, set up in netplan (apply it with `netplan try`: it carries your ssh
  session). `xenbr1`, an Open vSwitch bridge, created once:
  `apt install -y openvswitch-switch && ovs-vsctl add-br xenbr1`. `sandboxd`
  configures the per-VLAN analysis networks on it at every start and refuses
  to run without it, but does not create it.
- **Root's ssh key on Dom0, without a passphrase.** The Makefile reaches the
  platform DomU as root with it, hundreds of lines deep.
- **A name for the browser-facing side**, or the platform's address in its
  place. A Cloudflare account only if you want the tunnel ("Reaching it from a
  browser", below).
- **Disk on `/`** for the ISOs (2.1 GB Ubuntu server, 6.7 GB Windows 11) and the
  Xen and DRAKVUF builds; `misc/iso/` is in `.gitignore`.

### `Makefile.local`

Host values live in an **untracked** `Makefile.local` at the repository root.
The Makefile reads it first and every default yields to it. Five are required:

```make
RSA_KEY := ssh-ed25519 AAAA... root@dom0   # Dom0 root's PUBLIC key, one line: goes into the DomU and the Ubuntu guest
VMADDR := 192.0.2.10/24                    # THIS host's platform DomU: its address, written into it and dialled afterwards. No default
SANDBOX_WEB := sandbox.example.com         # the browser-facing name: TLS SANs, BROWSER_ORIGIN, api.env. No DNS: the address in VMADDR
ANALYSIS_VM_USER := user                   # the analysis guests' user; also SANDBOXD_ANALYSIS_USERNAME
ANALYSIS_VM_PASS := ...                    # the analysis guests' password
# Only when the Makefile's defaults are wrong for this host:
#VMROUTE := 192.168.1.1                    # the platform's gateway
#WORKER_ID := dom0-1                       # this host's name on the platform. Two hosts of one platform need two names
#SANDBOXDIP := 192.168.1.6                 # Dom0's address: a SAN of the dom0-lab certificate
#S3_QUOTA := 400                           # GiB: the object store's layout and bucket quota
#S3_RETENTION := 30                        # days
#INSTALLERS_MIRROR :=                      # win_installers looks first on the platform, port 9100; empty disables it
#RDTSC_POC := 0                            # no RDTSC compensation. Read "Before the first start" below before you set it
# And the sizes: "The host's size", below
```

`scripts/check-secrets.sh` does not read Makefiles. The file being untracked
is what keeps the password out of history; never commit it.

### The host's size

The defaults are the lab's, a host with 32 GiB and 24 CPUs. **On a smaller one, put
the sizes in `Makefile.local` before the first target.** For 16 GiB and 4 CPUs:

```make
DOM0_MIB := 4096
DOM0_VCPUS := 1
PLATFORM_MIB := 3072
PLATFORM_VCPUS := 1
GUEST_MIB := 6144                          # the Ubuntu and the Windows guest, golden image and template alike
GUEST_VCPUS := 2
#INJECTION_HEADROOM := 120                 # seconds, if jobs fail before their sample starts. 60 is the default and the least
```

| Setting | Default | In force after |
|---|---|---|
| `DOM0_MIB`, `DOM0_VCPUS` | 8192, 8 | `make xen` and a reboot. Where Xen runs already, the same change in `/etc/default/grub.d/xen.cfg`, `update-grub2` and a reboot do as well |
| `PLATFORM_MIB`, `PLATFORM_VCPUS` | what `misc/xen-vms/platform.cfg` says: 4096, 4 | `make web_vm`; on a platform that exists, `xl shutdown platform`, then `make sandboxd`, which starts it |
| `GUEST_MIB`, `GUEST_VCPUS` | 8192, 4 | `make *_analysis_vm`. After that `make setup_hooks_*`, with the template's volume removed first, and a new `xl save`: a saved guest keeps its size. The golden guest follows by itself |
| `INJECTION_HEADROOM` | 60 | `make sandboxd` and a restart of `sandboxd` |

**One guest has to fit.** Clones get the host's memory less Dom0's, the
platform's and 2000 MiB for Xen, and each takes `GUEST_MIB` + 150. With the
values above that is 16384 - 4096 - 3072 - 2000 = 7216 for a guest of 6294.
`make sandboxd` stops before it builds anything when not even one fits, and says
what one needs and what is there.

- **A platform with a size of its own is started from `state/xen-vms/platform.cfg`**,
  which `make` writes: `xl create state/xen-vms/platform.cfg` after a reboot. The
  tracked file would start it with 4096 MiB, and the memory for the guest is gone.
- **Not measured: Dom0 with 4096 MiB.** One job's postprocessing may take 3072
  of them (`SANDBOXD_POSTPROCESS_MAX_MIB`), beside the kernel, DRAKVUF and the
  daemon. The limit was made for 8192.

### Whose platform it is

`make web_sandbox`, `make sandboxd` and `make win_installers_mirror` change the
platform at `VMADDR`. **They ask it first which Dom0 it belongs to**
(`scripts/platform-owner.sh`), because an address does not say that. The platform
answers with `/etc/drakvuf-dom0`: a hash of that Dom0's machine-id, and its name.
`make web_vm` writes the file into the platform it builds.

| The platform | The target |
|---|---|
| names this host | runs |
| has no such file, as every platform built before 2026-12-31 | stops before its first write. `make <target> CONFIRM_PLATFORM=<its address>`, **once**: the file is then written |
| names another host | stops before its first write. With `CONFIRM_PLATFORM=<its address>` it runs, that one time, and the file stays as it is |

The confirmation counts only on the command line, not in `Makefile.local` or in
the environment. `make platform_is_ours` only asks, and with the confirmation
writes a missing file.

- **A second host that works for the same platform** needs a `WORKER_ID` of its
  own. `make sandboxd` gives that worker a new token, and the host that had the
  old one is locked out.
- **A reinstalled Dom0 counts as another host.** To give it the platform, remove
  `/etc/drakvuf-dom0` there and confirm once.

### The sequence

Three places. **Dom0 (no Xen)** is the plain Ubuntu kernel, the only boot
`make xen` may run on; on an existing Dom0 the switch is `evasion-tests/README.md`
§7.7. **Dom0** is Dom0 booted on Xen, as root, in the checkout. **VNC** is a
guest's console on Dom0's loopback: `ssh -L 5900:127.0.0.1:5900 root@dom0`
from your machine, then a viewer on `localhost:5900`. The platform DomU is
reached by the Makefile itself, over ssh as root.

```bash
# DOM0 (no Xen), as root
git clone --recursive -b stable https://github.com/evilbootloader/drakvuf-multios-sandbox.git /root/drakvuf-multios-sandbox
cd /root/drakvuf-multios-sandbox
test -f /root/.ssh/id_ed25519.pub || ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519
$EDITOR Makefile.local                 # the block above; RSA_KEY is the content of /root/.ssh/id_ed25519.pub
make xen                               # builds Xen with the patches and the host's identity, installs it, makes it the GRUB default
# On a CPU that crashes the toolchain under a full build (the lab's i9-13900KF does):
#   taskset -c 16-31 make xen           -- docs/TROUBLESHOOTING.md, "make xen -- internal compiler error"
reboot

# DOM0 (Xen), as root
cd /root/drakvuf-multios-sandbox
xl dmesg | grep RDTSC_POC              # "compensation enabled"; xen-rdtsc-poc.service fails otherwise
make web_vm                            # the platform DomU from nothing. Asks for its root password. REFUSES to run over an existing one
make web_sandbox                       # Postgres, migrations, Garage, TLS, the API, nginx. Re-runnable: keeps what exists.
                                       # It checks out THIS checkout's HEAD on the DomU from GitHub, so that commit must be pushed
make sandboxd                          # libvmi + DRAKVUF, tor + FakeNet-NG, Dom0's certificates, the daemon's venv and env file. Re-runnable

# Optional: names for the library functions of statically linked samples. Hex-Rays' signature bundle, downloaded
# from their portal by hand; without it a stripped static sample is hooked by its Go table or not at all
make signature_sets IDA_SIGNATURES=<signatures-bundles-<version>.zip>

make gen_firmware_vms

make windows_analysis_vm               # win_installers first: 8 installers fetched once -- from the lab's mirror, or from the vendor when
                                       # the mirror has none. Their hashes in automation/win-installers.list are a record, not checked.
                                       # Then the modified ISO and the installer booted. VNC: wait for the desktop, shut down from inside
make win_installers_mirror             # publish the eight files to the platform's mirror (nginx on 9100, LAN only),
                                       # so a vendor's next release changes nothing while the mirror has them
make modify_windows                    # boots it again to tune (Defender, updates, ...); shut down from inside
make setup_hooks_windows               # guest DOWN first. Profiles, the sandbox snapshot, boots it, records explorer.exe's PID
#   Leave it running AT LEAST 20 MINUTES: every clone restores with this uptime, and a two-minute uptime is a sandbox tell.
#   Do not restart it (the PID is the running explorer.exe). Then, by hand:
xl save windows_analysis_sandbox state/windows_sandbox.bak state/xen-vms/windows_sandbox.cfg
cp state/xen-vms/windows_sandbox.cfg state/   # what it was saved with: the next setup_hooks_windows writes the other one again

# Optional: a real display card for the Windows analyses that ask for it. GPU_PCI in Makefile.local;
# docs/runbooks/19-gpu-passthrough.md has the whole procedure
make gpu_host                          # Dom0 leaves the card alone. Reboot if it did not already
                                       # Then scripts/gpu-firmware.py save (runbook 19 §2): without its copies sandboxd does not offer the card
make setup_hooks_windows_gpu           # guest DOWN first. A second template from the same golden image. Same 20 minutes, then by hand:
xl save windows_analysis_gpu_sandbox state/windows_gpu_sandbox.bak state/xen-vms/windows_gpu_sandbox.cfg
cp state/xen-vms/windows_gpu_sandbox.cfg state/

make ubuntu_analysis_vm                # autoinstall from the server ISO; the guest powers itself off when done. Watch it over VNC
make modify_ubuntu                     # optional: boot it, check the desktop logs in; shut down from inside
make setup_hooks_ubuntu                # guest DOWN first. linux.json from the debug kernel, the snapshot, boots it, anchor PID 1
#   Same 20 minutes, then by hand:
xl save ubuntu_analysis_sandbox state/ubuntu_sandbox.bak state/xen-vms/ubuntu_sandbox.cfg
cp state/xen-vms/ubuntu_sandbox.cfg state/

# STOP. On a host where this has not been done yet, "Before the first start" below comes first:
# run the evasion tests, or turn rdtsc-poc off and know what then detects the sandbox.

# DOM0 (Xen), as root, in tmux: the daemon runs in the foreground and has no systemd unit
set -a; . /etc/sandboxd/sandboxd.env; set +a
.venv-sandboxd/bin/python -m sandboxd.daemon
```

Then back up `state/` (the saved guests and the identity) and `profiles/`:
none of it is tracked, and the identity cannot be drawn again.

### Before the first start: can a sample see this host by its timing?

**On a new host, choose one of these two before you start `sandboxd`.** Each of
DRAKVUF's traps stops the guest, and a sample sees that with two reads of the
TSC. `make xen` installs a compensation for it (`rdtsc-poc`), but its limits were
measured on one machine, an i9-13900KF. **Whether they hide the guests on yours
is not known until you measure it.**

**Either: run the evasion tests.** This is the moment for them, with the guests
saved and `sandboxd` not running. Set them up first (steps 1 to 4 of
["Evasion tests"](#setting-them-up-linux-windows-or-both)), then:

```bash
# YOUR MACHINE, in evasion-tests/, in tmux
export VARIANTS=variants/new-host.txt
ONLY="baseline control_off" ./rdtsc_search.sh                                      # Linux
ONLY="baseline control_off" ALKHASER_ARGS='--check TIMING_ATTACKS --sleep 1' \
    DRAKVUF_TIMEOUT=300 ./alkhaser_search.sh                                       # Windows
```

Read `variants.csv` of both searches:

1. **`control_off` must be detected** (`fail` on Linux, `detected` on Windows). It
   compensates nothing. If it passes, the test does not work on this host and the
   other results mean nothing.
2. **`baseline` is `pass` in both guests**: start `sandboxd`.
3. **`baseline` is anything else in one of them**: run the searches again without
   `ONLY`. They try nine more variants. Take one that is `pass` in **both**
   guests, because both run on the same Xen, and make it this host's
   (`evasion-tests/README.md` §6.3).

**Or: turn the compensation off, knowing what sees the sandbox then.** Put
`RDTSC_POC := 0` into `Makefile.local`, so that `make xen` leaves it off. On a
Xen that is already installed, also:

```bash
# DOM0, as root. Takes the option off the installed boot line, then reboots
sed -i '/^GRUB_CMDLINE_XEN_DEFAULT=/s/ rdtsc-poc=1//' /etc/default/grub.d/xen.cfg &&
systemctl disable xen-rdtsc-poc.service && update-grub2 && reboot
```

| What a sample can do | Without the compensation | Measured on the i9, 2026-11-01 |
|---|---|---|
| **RDTSC red pill** (`rdtsc; sidt; rdtsc`) | **detects** | every run, Ubuntu |
| **RDTSC around an instruction that forces a VM exit** (CPUID; al-khaser 14011) | **detects** | 7 runs of 7, Windows |
| **RDTSC Locky trick** (al-khaser 14010) | not certain: test it | 0 runs of 7, Windows |

Locky is the odd one. It looks for a system call that is *too short*, so
DRAKVUF's delay hides from it, and it was the compensation that set it off: in 11
runs of 12 with the values before 2026-11-15, in none of 12 since. Do not count
on either result on another host. `control_off` above shows all three for yours.

`sandboxd` logs a warning at every start while the option is off.

### Submitting samples in bulk

Feeding it from MalwareBazaar, from a workstation that reaches both abuse.ch
and the platform: `scripts/bazaar-submit.py` asks for the abuse.ch Auth-Key
and the platform login, pulls recent `exe` and `elf` samples, keeps the ones
whose headers say x86 or x86-64, submits each to the matching guest with a
trace length drawn at random between 120 and 1200 seconds, keeps two jobs in
flight (`--concurrent`), and publishes each as it ends: everybody who reaches the
site can read the report, and every account can download the files. `--private`
leaves each analysis to the submitting account. Samples
over `--max-bytes` are skipped, by default
just under 100 MB: that is where the Cloudflare tunnel's free plan stops a
request body, well before the platform's own 1 GiB cap. Without the tunnel it
can be raised, and `--cacert` names the internal CA. Samples
live only under its `--workdir`, are never executed there, and are deleted
after upload. `platform/.venv` has all it needs, the reader for abuse.ch's AES
zips included, pinned by hash (`platform/requirements.txt`).

```bash
# WORKSTATION
platform/.venv/bin/python scripts/bazaar-submit.py --platform https://sandbox.example.com --count 5
platform/.venv/bin/python scripts/bazaar-submit.py --platform https://sandbox.example.com --os ubuntu --seconds 600 --dry-run
```

Measuring the signatures against samples whose answer is known:
`scripts/detection-eval.py submit` runs malicious samples from MalwareBazaar and
benign ones beside them, with `bazaar-submit.py`'s options. The benign samples
are drawn at random from the Ubuntu archive of the guest's release and from
Scoop's command-line `main` bucket, both of which publish a hash per file, and
each is dropped if MalwareBazaar knows it. `--query detections` takes the
malicious side from MalwareBazaar's recent detections, one family at a time
(`--per-family`), and no file is submitted when the state files or the platform
already hold a run of it on that guest. `report` then fetches every run's
`cape_results.json` and ranks the signatures by how often they fire on each
side. It also replays the malscore with the severities in this checkout, so
editing a severity and rerunning `report` shows its effect without a new
analysis.

```bash
# WORKSTATION
platform/.venv/bin/python scripts/detection-eval.py submit --platform https://sandbox.example.com --malicious 20 --benign 20 --os ubuntu
platform/.venv/bin/python scripts/detection-eval.py report --platform https://sandbox.example.com --os ubuntu
```

Creating users when registration is not active:
```
# PLATFORM DOMU, as root
ssh <PLATFORM_VM_IP>
cd /opt/platform/src/platform
sudo -u platform DATABASE_URL=postgresql:///sandbox_platform \
  .venv/bin/python create_user.py you@example.com --balance 100000  # balance is in seconds
```

### Reaching it from a browser

**Open `https://<SANDBOX_WEB>`, without a port.** `make web_sandbox` puts nginx
on the platform's 443 (`automation/web-front.conf`): the UI and the API at `/`,
the object store at `/analysis`, one origin. Do not browse to `:8000`. That is
the API's own port, for Dom0 and the tunnel; a page opened there loads, but the
browser blocks its uploads, because the store is then another origin.

1. **The name has to lead to the platform's address** (`VMADDR`): a record in
   your LAN's DNS, or a line in the hosts file of each machine that uses it.
   Without either, put the address itself into `SANDBOX_WEB` before the first
   `make web_sandbox`; the certificates are issued for what stands there.
2. **The browser has to trust the certificate.** It comes from the internal CA:
   import `/etc/sandbox_platform/tls/ca.crt` from the platform. Or use a
   certificate of your own for the name: the full chain as
   `/etc/nginx/tls/web.crt`, its key as `/etc/nginx/tls/web.key`, then
   `systemctl reload nginx`. `make web_sandbox` keeps a pair the internal CA
   did not issue. Renewing it is yours.
3. **From the Internet**, without the tunnel: a public DNS record and TCP 443
   forwarded to the platform. Forward nothing else, not 8000, 9000 or 9100. Your
   address is then public, and the login with its rate limit is what stands
   between it and the Internet; give every account a second factor.

### Cloudflare tunnel on WEB SANDBOX (optional)

For reaching the platform from the Internet with no port open. It goes to 8000
and 9000 by its own rules, not through 443, so both ways in work side by side.
Its free plan stops an upload at 100 MB; the front has no such limit.

Everything in this block runs on the platform DomU, as root.

```
# PLATFORM DOMU, as root
ssh <PLATFORM_VM_IP>

grep '^TRUSTED_CLIENT_IP_HEADER=CF-Connecting-IP' /etc/sandbox_platform/api.env   # web_sandbox sets it

curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg \
  -o /usr/share/keyrings/cloudflare-main.gpg
echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" \
  > /etc/apt/sources.list.d/cloudflared.list
apt-get update && apt-get install -y cloudflared

cloudflared tunnel login
cloudflared tunnel create sandbox-platform
cloudflared tunnel route dns sandbox-platform <SANDBOX_DOMAIN>

install -d -m 750 /etc/cloudflared
mv ~/.cloudflared/<UUID>.json /etc/cloudflared/
chmod 600 /etc/cloudflared/<UUID>.json

useradd --system --no-create-home --shell /usr/sbin/nologin cloudflared || true
cp /etc/sandbox_platform/tls/ca.crt /etc/cloudflared/ca.crt
chown -R cloudflared:cloudflared /etc/cloudflared

cat > /etc/systemd/system/cloudflared.service <<EOF
[Unit]
Description=Cloudflare Tunnel (browser-facing ingress)
After=network-online.target sandbox-api.service
Wants=network-online.target

[Service]
Type=notify
User=cloudflared
Group=cloudflared
ExecStart=/usr/bin/cloudflared --no-autoupdate --config /etc/cloudflared/config.yml tunnel run
Restart=on-failure
RestartSec=5
TimeoutStartSec=0

NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload

cat > /etc/cloudflared/config.yml <<EOF
tunnel: UUID
credentials-file: /etc/cloudflared/UUID.json
# /etc/cloudflared/config.yml
ingress:
  # bucket FIRST -- cloudflared matches in order
  - hostname: SANDBOX_DOMAIN
    path: ^/analysis(/|$)
    service: https://VM_IP:9000
    originRequest:
      caPool: /etc/cloudflared/ca.crt
  - hostname: SANDBOX_DOMAIN
    path: ^/api/v1/worker(/|$)
    service: http_status:404
  - hostname: SANDBOX_DOMAIN
    service: https://VM_IP:8000
    originRequest:
      caPool: /etc/cloudflared/ca.crt
  - service: http_status:404
EOF
chown cloudflared:cloudflared /etc/cloudflared/config.yml
cloudflared --config /etc/cloudflared/config.yml tunnel ingress validate
systemctl enable --now cloudflared
systemctl status cloudflared --no-pager | head -5
```

Until 2026-08-28 this ran nested inside Proxmox, three layers deep. Proxmox was
erased in the bare-metal migration; documents naming `pve1`, VM 101 or CT 102
predate it. `docs/CURRENT-STATE.md` §2a lists what that invalidated.

The original path — dropping a file into `/malware_incoming/<os>/` for a per-OS
`dirwatch` watcher to pick up — was **removed on 2026-09-15**, along with the
shell and C pipeline behind it. See
`docs/architecture/automation-files.md` for what each of those files did and
what replaced it.

## The components

| | |
|---|---|
| **`automation/`** | host provisioning and deployment assets — `network-setup.sh` (the per-VLAN isolated networks), `platform.env`, the egress configs, and the Xen patch and GRUB config `make xen` installs. Not the pipeline; that is `sandboxd/` |
| **`sandboxd/`** | the Dom0 orchestrator. Claims jobs from the platform, admits them against real host capacity, runs the pipeline, uploads artifacts, and reports state. Python; runs in the foreground with **no systemd unit** |
| **`platform/`** | the web tier: FastAPI, Postgres job queue, Garage object store (MinIO until 2026-10-02), server-rendered UI, nginx in front of both on 443 (a Cloudflare tunnel instead or beside it) and an internal CA inward. Runs in its own PVH DomU and **never executes a sample** — that asymmetry is what the whole trust boundary rests on |

Dom0 opens every connection and has no inbound listener; the platform answers
requests and never makes them.

## The OS targets

All three are current, at different stages:

| Target | State |
|---|---|
| **Ubuntu** | Evidenced end to end, including through the platform |
| **Android/BlissOS** | Automation complete, in `sandboxd/guests.py`. **Both sample kinds evidenced through the platform** — native ELF, and APK install + `am start` |
| **Windows** | Evidenced end to end with a transcript on 2026-11-04 (`docs/runbooks/18-deploy-with-makefile.md` §6b), on the image the Makefile builds; before that, one operator-confirmed run on 2026-09-05. **No per-plugin validation yet**: a job completing does not mean every plugin produced what it should |

## Running it

Every repository-owned asset resolves from the invoking code's own location,
so the checkout works at any path — the Dom0 checkout happens to be at
`/root/drakvuf-multios-sandbox`, but nothing requires that.

Analyses are submitted through the platform's web UI. On Dom0, `sandboxd` is
started in the foreground with its environment file sourced first; it exits
immediately without `SANDBOXD_API`, `WORKER_TOKEN` and `SANDBOXD_TOTAL_MIB`,
because there is no safe default for how much memory a Dom0 may hand to clones.
`docs/CURRENT-STATE.md` §1.2 has the exact invocation.

Host configuration lives in `sandboxd/config.py`, which is the source of truth;
`scripts/gen-xen-configs.py` pushes its values into `automation/platform.env`,
`misc/*_sandbox.cfg` and `misc/xen-vms/platform.cfg`, which cannot import Python.
The clones are not pinned by it: they are restored with the configs that `make`
writes to `state/xen-vms/`, which have no `cpus` line.

A fresh checkout also needs a LibVMI profile in `profiles/` and a saved
guest state in `state/`; neither is git-tracked. See `profiles/README.md`,
`state/README.md`, and `docs/runbooks/02-deploy-repo-relative-paths.md`.

## Repository layout

- `automation/` — host provisioning and deployment assets: `network-setup.sh`
  (executed by `sandboxd` at every daemon start), host-global `platform.env`,
  the egress configs (`torrc`, `drakvuf-tor@.service`, `fakenet.*`,
  `drakvuf-egress.target`) that `make sandboxd` installs, and the Xen patches,
  unit and GRUB config that `make xen` installs
  (`xen-altp2m-pause-vcpu.patch`, `xen-rdtsc-poc.patch`,
  `xen-guest-identity.patch`, `xen-rdtsc-poc.service`, `xen-grub.cfg`). The
  shell and C pipeline that used to live here was deleted 2026-09-15 — see
  `docs/architecture/automation-files.md`.
- `sandboxd/` — the Dom0 orchestrator and its tests. **This is the analysis
  pipeline**: clone, isolate, preconfigure, trace, collect, destroy, shared
  across all three OS targets and driven by the platform's queue, with
  host-global admission control instead of fixed clone slots. See
  `docs/architecture/analysis-pipeline.md`.
- `platform/` — the FastAPI service, SQL migrations, Garage provisioning
  (`platform/garage/`), the server-rendered UI, and its tests. See
  `docs/architecture/platform.md`.
- `misc/xen-vms/` — `platform.cfg` (the PVH domain the web tier runs in),
  `autounattend.xml`, and plain versions of the guests' configs. **The guests' own
  are in `state/xen-vms/`**, not tracked: the golden guests' `ubuntu.cfg` /
  `windows.cfg` and their `*_sandbox.cfg` clone templates, which the Makefile
  writes with this host's sizes and identity and `sandboxd` reads. A second
  tracked set, `misc/*.cfg`, is where
  `scripts/gen-xen-configs.py` writes the CPU partition; the two disagree, and
  reconciling them is an open item (`docs/runbooks/18-deploy-with-makefile.md`,
  "Open questions").
- `evasion-tests/` — the RDTSC and al-khaser searches: do the guests give the
  sandbox away under DRAKVUF, and which Xen build hides it best. Run from a
  second machine, because they reboot Dom0. See below, and
  `evasion-tests/README.md`.
- `injection-tests/` — small programs that run code in a process they did not
  start, one technique each, and the scripts that run them in clones on Dom0 and
  print what the report followed. For after a change to `trace_split.py`, the
  plugins that feed it or an injection signature. `injection-tests/README.md`.
- `scripts/` — repository tooling: the suite-enforced generators
  (`gen-current-state.py`, `gen-doc-index.py`, `gen-xen-configs.py`),
  `check-refs.py`, `check-secrets.sh`, `xen-identity.py` (the guests'
  hardware identity, used by `make xen` and the guest targets),
  `platform-owner.sh` (whose platform it is, asked before a target writes to it),
  `host-size.py` (what the sizes in `Makefile.local` come to)
  and `windows-symbol-profiles.py`.
- `profiles/` — LibVMI/DRAKVUF kernel profiles: `linux.json`, `windows.json`
  and the Windows DLL profiles, written by `make setup_hooks_*`. **Not
  git-tracked**: tens of MB of `dwarf2json`/`pdbconv` output per kernel build.
  `profiles/README.md`.
- `state/` — Xen `xl save` memory images for the sandbox templates, named after
  the origin domain, plus `xen-identity.json`, `firmware/` and `xen-vms/`, this
  deployment's hardware identity and the configs with it. **None git-tracked.** Back them up: the
  identity is drawn at random on the first `make xen` and cannot be recovered.
- `docs/INDEX.md` — generated index of every heading in `docs/`, as
  `path:line — heading`. Start here when looking for where a topic is covered.
- `docs/CURRENT-STATE.md` — what the lab actually is right now, with a
  confirmed date per fact and a superseded-facts table. **Read before asserting
  any deployment fact.**
- `docs/roadmap/` — milestones, dependency graph, risk register, architecture
  decisions still needing experiments.
- `docs/architecture/` — the analysis pipeline, the platform, networking, the
  live console, result schema, upstream-DRAKVUF strategy, licensing.
- `docs/checklists/` — per-OS implementation checklists with execution
  evidence. These track what has been done, distinct from the roadmap.
- `docs/runbooks/` — dated execution transcripts from real Dom0 work, numbered
  oldest to newest. Append-only evidence: annotate, never edit in place.
  **01–10 describe the nested Proxmox lab** that was erased on 2026-08-28.
- `docs/reviews/` — dated whole-project assessments.
- `docs/workflow-ci.md` — the CI design: a GitHub-hosted static tier
  (implemented, `.github/workflows/static-checks.yml`) and a self-hosted Xen
  integration tier (DRAFT-026b, not implemented).
- `docs/Project-definition.txt`,
  `docs/drakvuf-on-xen-nested-within-proxmox.md`, `docs/android_setup.md` —
  the original infrastructure setup guides. Historical provenance, kept
  verbatim and not synced with later renames or fixes — see `CLAUDE.md`.
- `.github/issue-drafts/` — locally-drafted GitHub issues, reviewed before
  anything is published with `gh`.

## Development lifecycle

This project uses a `PLAN → CREATE → TEST → DEPLOY` lifecycle with human
review gates. See `CONTRIBUTING.md`.

## Testing

```bash
bash -n SCRIPT       # shell scripts
dash -n SCRIPT       # they execute under dash in production — see CLAUDE.md
shellcheck SCRIPT
make -n TARGET       # the Makefile: expands a recipe without running it

git submodule update --init                              # once: the rule sets the next line tests with
platform/.venv/bin/python -m pytest sandboxd/tests -q   # sandboxd; needs no infrastructure
scripts/dev-services.sh                                  # bring up Postgres + an object store locally
cd platform && .venv/bin/python -m pytest -q             # platform; needs both
```

The Makefile's targets run only on Dom0, so `make -n` is all a development
container can do with them. Running them for real, in order, with what to
expect from each, is `docs/runbooks/18-deploy-with-makefile.md`, run top to
bottom on 2026-11-04.

**Never run the platform suite against the deployment.** Its `conn` fixture
truncates the jobs table. `TEST_DATABASE_URL` defaults to
`sandbox_platform_test`, which is why it is safe in a development container and
destructive anywhere else.

`shellcheck` exits 0 as of DRAFT-031 (2026-08-11) — run it bare, without a
severity flag, since it reads `.shellcheckrc` automatically and that is the
command CI runs. The baseline disables **one** code (SC1091) over one file,
recorded in `.shellcheckrc` with the issue that owns removing it. SC2086 and
SC2009 were retired on 2026-09-15 with the scripts that carried their findings,
so both are live again — read that file before reading a clean run as clean
code.

`dash -n` matters as much as `bash -n`: `automation/network-setup.sh` declares
`#!/bin/sh` and is interpreted by `dash` in production, so `bash -n` alone
accepts bashisms that fail silently there. The `evasion-tests/` scripts are
bash and say so.

## Infrastructure boundary

Commands targeting Xen, LVM, OVS, the Android sandbox, or malware samples
must be presented for manual execution on the real Xen Dom0 host — they are
never assumed runnable in a generic development environment. See
`CLAUDE.md` for the full list of commands this applies to and the current
Ubuntu/Android naming conventions.

## Working with Claude Code on this repo

This project is developed with Claude Code. `CLAUDE.md` carries the
project-specific rules; see Anthropic's
[Claude Code best practices](https://code.claude.com/docs/en/best-practices)
for general guidance on the tool itself.


## Evasion tests — RDTSC and al-khaser

`evasion-tests/` holds two searches that run a detection program inside the
analysis guests while DRAKVUF traces them, and record whether it found the
sandbox. `rdtsc_search.sh` runs `detector.c` in the Ubuntu guest: a red pill,
`sidt; rdtsc; sidt; rdtsc`, detected when the two reads are more than 100
cycles apart, which is the test Xen's RDTSC compensation was built and
measured against. `alkhaser_search.sh` runs
[al-khaser](https://github.com/ayoubfaouzi/al-khaser) in the Windows guest with
a patch that gives every check a code, so the trace names each detection.
Each search walks a list of Xen **variants**, values for the compensation's
`#define`s, and for each one builds and installs that Xen on Dom0, reboots
into it, runs the tests, and puts Dom0 back as `make xen` left it when it
ends.

`evasion-tests/README.md` is the procedure. `docs/architecture/rdtsc-poc.md`
is what the compensation does, its known gaps, and how to operate it;
`docs/architecture/guest-identity.md` is what al-khaser measured.

### Setting them up: Linux, Windows or both

Each guest has its own search. Set up the one you want, or both:

| | Linux (the Ubuntu guest) | Windows |
|---|---|---|
| Search | `rdtsc_search.sh` | `alkhaser_search.sh` |
| What runs in the guest | `detector.c`, one RDTSC red pill. The search builds it on Dom0 | al-khaser, its whole list of sandbox checks. You cross-build it on your machine |
| Entries in `site.conf` | `LINUX_VM1`, `LINUX_VM2` | `WINDOWS_VM1`, `WINDOWS_VM2` |
| One test takes | about 2.5 minutes | about half an hour, or minutes for the timing checks alone |
| `baseline` should give | `pass` | `detected`: some checks fire for reasons other than timing (`docs/architecture/guest-identity.md` §5) |
| Steps | 1, 2, 3, 5 | 1, 2, 4, 5 |

**Step 1, both: what has to be there first**

- **The install above, run from Dom0's checkout**: `make xen`, `make sandboxd`,
  and `setup_hooks_ubuntu` or `setup_hooks_windows` with its `xl save` for each
  guest you test.
- **A second machine** to run the searches from, because they reboot Dom0. It
  needs root ssh to Dom0 by key, `tmux`, 7-Zip, and this repository cloned with
  `--recursive` **at Dom0's commit**: the search compares the Xen patch and the
  `drakvuf` submodule and refuses to run on a difference.
- **`/boot` on a plain partition**: `grub-probe --target=abstraction
  /boot/grub/grubenv` on Dom0 must print nothing. Then prove once by hand that
  Dom0 boots with and without Xen unattended (`evasion-tests/README.md` §7.7).
- **`sandboxd` stopped.** Every reboot would kill its clones. The platform DomU
  goes down too; start it again afterwards with
  `xl create misc/xen-vms/platform.cfg`, or `state/xen-vms/platform.cfg` where
  `Makefile.local` gives it a size.
- **The RDTSC compensation on.** Both commands must print a line:

  ```bash
  # DOM0 (Xen), as root
  xl info xen_commandline | grep rdtsc-poc=1
  xl dmesg | grep 'RDTSC_POC: compensation enabled'
  ```

  **The second line alone proves nothing.** Xen prints it when
  `xen-rdtsc-poc.service` presses the `d` key, with or without the boot option,
  and without the option no guest is compensated. The searches refuse to start
  without it. If the first command prints nothing, add it:

  ```bash
  # DOM0, as root. Adds the option to the installed boot line, then reboots
  sed -i '/^GRUB_CMDLINE_XEN_DEFAULT=/{/rdtsc-poc=1/!s/"$/ rdtsc-poc=1"/}' /etc/default/grub.d/xen.cfg &&
  systemctl enable xen-rdtsc-poc.service && update-grub2 &&
  grep -q 'multiboot2.*rdtsc-poc=1' /boot/grub/grub.cfg && reboot
  ```

  `make xen` writes that file again, with the option unless `Makefile.local` has
  `RDTSC_POC := 0`: take that line out too.

**Step 2, both: the test VMs and `site.conf`**

Each test restores the guest's saved state onto a throwaway snapshot, with a Xen
config of its own. Never restore onto `ubuntu_sandbox` or `windows_sandbox`
themselves: that ruins the saved state. The benchmark refuses a config that does.

```bash
# DOM0 (Xen), as root. Two test VMs per guest. Writes only to /root/evasion-tests
GUESTS="ubuntu windows"          # or just one of them
mkdir -p /root/evasion-tests
for g in $GUESTS; do for n in 1 2; do
    f=/root/evasion-tests/${g}_test$n.cfg
    sed -e "s|^name *=.*|name = '${g}_test$n'|" \
        -e "s|/dev/vg-root/${g}_sandbox,|/dev/vg-root/${g}_sandbox-test$n,|" \
        /root/drakvuf-multios-sandbox/state/${g}_sandbox.cfg > $f
    [ $n = 1 ] || sed -i -E 's/mac=[0-9A-Fa-f:]+,//' $f      # two guests never share a MAC
    echo "vncdisplay = $((n - 1))" >> $f
done; done
grep -H -E '^(name|disk|vif)' /root/evasion-tests/*_test?.cfg
```

Every `disk` must end in `-test1` or `-test2`, and VM1's `vif` must have a
`mac=`. The configs come from the copies in `state/` that you made after `xl save`.

```bash
# YOUR MACHINE, in evasion-tests/. site.conf is untracked
cp site.conf.example site.conf && $EDITOR site.conf
```

- Fill in `DOM0` and `SSH_KEY`, and `BUILD_CPUS` if the CPU crashes under a full
  build.
- Point `REMOTE_OUT_BASE` at a disk with room: one al-khaser test writes tens of
  GB on Dom0. After each test the DRAKVUF logs move to `RESULTS_BASE` on your
  machine, 7-zipped.
- The VM entries already have the names used above. Each search reads only its
  own guest's, so leave the other's alone.
- Two test VMs need 16 GiB beside Dom0. With less, empty the second one
  (`LINUX_VM2=${LINUX_VM2-}`, the same for Windows); a test then takes twice as
  long.

**Step 3, Linux only: try the detector once, without a reboot**

```bash
# DOM0 (Xen), as root, sandboxd stopped. Snapshot, restore, 55 s of DRAKVUF, teardown
cd /root/drakvuf-multios-sandbox/evasion-tests
gcc -o /root/evasion-tests/detector detector.c
GUEST=linux CFG=/root/evasion-tests/ubuntu_test1.cfg CLONE_NAME=ubuntu_sandbox-test1 \
    WORKLOAD=/root/evasion-tests/detector WORKLOAD_DST=/tmp/detector \
    CONFIGS=dev-syscalls DRAKVUF_TIMEOUT=55 OUT_DIR=/root/evasion-tests/try-linux ./benchmark_drakvuf.sh
grep -h exit_group /root/evasion-tests/try-linux/*-dev-syscalls.log | grep '/detector"' |
    grep -oE '"status":"?[0-9a-fx]+' | sort | uniq -c
```

Expect `dev-syscalls: status=0`, then a count of about 10 for status 0, which is
"not detected"; 1 is "detected". No count at all means the detector did not start
in the guest, for example because Dom0's glibc is too new for it
(`evasion-tests/README.md` §3.3).

**Step 4, Windows only: build al-khaser and try it once, without a reboot**

It needs LLVM and [xwin](https://github.com/Jake-Shadle/xwin), which downloads
Microsoft's CRT and SDK; running it accepts Microsoft's license.

```bash
# YOUR MACHINE, in evasion-tests/. Debian's LLVM packages leave clang-cl and llvm-ml out of PATH
sudo apt install clang-tools-19 lld-19 llvm-19
xwin --accept-license --arch x86_64 splat --output "$HOME/xwin-sdk"      # once
PATH=/usr/lib/llvm-19/bin:$PATH XWIN="$HOME/xwin-sdk" ./build_al_khaser.sh
scp build/al-khaser_x64.exe root@<dom0>:/root/evasion-tests/
```

```bash
# DOM0 (Xen), as root, sandboxd stopped. The timing checks alone, up to 5 minutes of DRAKVUF
grep '^SANDBOXD_INJECTION_PID_WINDOWS=' /etc/sandboxd/sandboxd.env       # explorer.exe, which starts al-khaser
cd /root/drakvuf-multios-sandbox/evasion-tests
GUEST=windows CFG=/root/evasion-tests/windows_test1.cfg CLONE_NAME=windows_sandbox-test1 \
    WORKLOAD=/root/evasion-tests/al-khaser_x64.exe WORKLOAD_DST='C:\Users\Public\al-khaser_x64.exe' \
    WORKLOAD_CMD_ARGS='--check TIMING_ATTACKS --sleep 1' HIDSIM=0 \
    CONFIGS=dev-syscalls DRAKVUF_TIMEOUT=300 OUT_DIR=/root/evasion-tests/try-windows ./benchmark_drakvuf.sh
grep -hoE 'al-khaser [0-9]+ (start|detected|blocked) [^"]*' /root/evasion-tests/try-windows/*-dev-syscalls.log | sort -u
```

Expect `dev-syscalls: status=0`, then a `start` line for each timing check (codes
14001 and up) and no `detected`. No line at all means al-khaser did not start.
Check that the PID is the one `setup_hooks_windows` recorded for **this** saved
state: a guest saved again has another.

**Step 5, both: the first search**

```bash
# YOUR MACHINE, in evasion-tests/, in tmux. Four reboots of Dom0 each: two for the variant, two to put it back
TESTS=1 ONLY=baseline ./rdtsc_search.sh          # Linux
TESTS=1 ONLY=baseline ./alkhaser_search.sh       # Windows
```

**For both guests, run them one after the other, never at the same time**: they
reboot the same Dom0. Chain them with `;`, not `&&`, because a search exits 1
when no variant passes, which is normal for al-khaser. If one could not put Dom0
back, the next refuses to start until you run `./restore_dom0.sh`. Without
`TESTS` and `ONLY`, a search tries every variant three times and takes hours.

This only shows that the searches work. On a new host the ones that decide
something are those of
["Before the first start"](#before-the-first-start-can-a-sample-see-this-host-by-its-timing).

> **What has been run.** The Linux search on 2026-11-04
> (`docs/runbooks/18-deploy-with-makefile.md` §7, `baseline` passed) and
> al-khaser's timing checks on 2026-11-15 (`docs/architecture/rdtsc-poc.md` §3,
> clean in 12 runs of 12). The al-khaser build on 2026-12-30, with LLVM 19 on
> Debian 13. **Candidate:** the single runs of steps 3 and 4. They use the
> searches' script and variables, but have not been run in this form on Dom0.

### Results

They land in `<RESULTS_BASE>/rdtsc-search/<timestamp>/` or
`alkhaser-search/<timestamp>/`: `ranking.txt`, and `results.csv` with one row per
run. Linux: `pass`, `fail`, `unstable` or `none`. Windows: `clean`, `detected`,
`unfinished`, `crashed` or `none`. The full DRAKVUF logs are beside them as
`<variant>/t01/.../*.log.7z` and not on Dom0 any more; `MOVE_LOGS=0` leaves them
there. `evasion-tests/README.md` §6.2 explains each verdict.

**The limits are in TSC cycles.** `RDTSC_USER_CLOSE` and
`RDTSC_USER_LAG_MAX` were measured at about 3 GHz. On a CPU with a clearly
different TSC rate (`xl info | grep cpu_mhz`), scale both and test around them;
`evasion-tests/README.md` §7 is about adapting the rest to other hardware.
