# Network architecture

> Verified-vs-proposed distinction: the current OVS/VLAN setup below is
> confirmed by direct source reading of `automation/network-setup.sh`
> (2026-08-07). The broader containment design goals are carried over from
> the brainstormed workstream list and are not yet implemented.

## Current implementation: `automation/network-setup.sh`

Provisions the isolated per-clone networking that `sandboxd`'s clone and
preconfig stages assume already exists. **Rewritten by DRAFT-028
(2026-08-11)**; the shape below is current. `sandboxd` executes this script
at every daemon start and is now its only caller.

- `modprobe 8021q` — VLAN kernel module.
- `echo 1 > /proc/sys/net/ipv4/ip_forward` — enables IP forwarding.
- `ip link set xenbr1 up`, after checking the bridge exists at all.
- For each VLAN `1..N` (`N` = clone count argument):
  `ip link add link xenbr1 name xenbr1.$i type vlan id $i` and gateway
  `172.16.$i.1/24`, both guarded so a re-run is not an error.

The filtering lives in **five dedicated chains**, replaced on every run:

| Chain | Table | Contents |
|---|---|---|
| `DRAKVUF_NAT` | `nat`, from `POSTROUTING` | `-o xenbr0 -j MASQUERADE` |
| `DRAKVUF_ISOLATION` | `filter`, inserted at head of `FORWARD` | clone-to-clone DROP, RFC1918 and link-local destination DROPs, then the terminal pair: uplink ACCEPT + `ESTABLISHED,RELATED` return ACCEPT, closed by DROPs in both directions |
| `DRAKVUF_TOR_PORTS` | `filter`, inserted at head of `INPUT` | DROPs of the tors' ports from anywhere but a clone or Dom0 itself, by each tor's unit before it starts (`automation/tor-ports.sh`) |
| `DRAKVUF_INPUT` | `filter`, inserted at head of `INPUT` | DROPs that keep the responders' ports from the LAN, the jump to the per-job chains, `ESTABLISHED,RELATED` ACCEPT, then DROP everything from `xenbr1.+` |
| `DRAKVUF_ISOLATION6` | `filter6`, head of `FORWARD` | DROP everything to or from `xenbr1.+` |
| `DRAKVUF_INPUT6` | `filter6`, head of `INPUT` | DROP everything from `xenbr1.+` |

The resulting posture:

```text
clone -> clone            DROP    (two independent rules)
clone -> LAN / RFC1918    DROP    (incl. the router's admin interface)
clone -> link-local       DROP    (incl. 169.254.169.254 metadata)
clone -> provider ranges  DROP    (100.64/10, 192.0.0/24, 198.18/15, 240/4, and the uplink's own network)
clone -> Dom0 itself      DROP    (replies to Dom0-initiated traffic allowed)
clone -> Internet         ALLOW   (MASQUERADE out the uplink)
clone -> anything, IPv6   DROP    (FORWARD and INPUT, no exceptions)
Internet -> clone         DROP    (except replies to what the clone opened)
```

### Why the chains are terminal (DRAFT-029, 2026-08-12)

No packet with `xenbr1.<n>` as its input or output interface reaches
`FORWARD`'s or `INPUT`'s default policy, in either address family. The
posture above therefore holds **whatever those policies are set to**, and
`network-setup.sh` sets none of them.

That is a deliberate choice of instrument. Until 2026-08-12 the
`clone -> Internet` permit was inherited rather than stated: the packet
fell through `DRAKVUF_ISOLATION` to `-P FORWARD`, which is `ACCEPT` on this
host. Nothing in `automation/` set that, asserted it, or would have noticed
it change — anything flipping it to `DROP` (a firewall package, Docker,
libvirt, an administrator) would have killed every clone's network
silently, and the only symptom would have been analyses that observed
nothing.

The obvious alternative — `-P FORWARD DROP` plus explicit permits — was
rejected for three reasons:

- It buys nothing on `INPUT`. `DRAKVUF_INPUT` already ends in an
  unconditional drop, so clone traffic to Dom0 is decided inside the chain.
  `-P INPUT DROP` would govern only *non-clone* traffic, which is Dom0 host
  hardening rather than analysis-network containment — and it is the most
  effective way there is to lock an operator out of a headless L1 guest.
- `-P FORWARD DROP` applies to every forwarding path on the host, not just
  the analysis network. That is a policy decision about Dom0, made by a
  script whose job is provisioning one bridge.
- A terminal chain gives the identical guarantee with a blast radius of
  exactly the interfaces it names, and keeps the property the chains were
  built for: the whole posture stays readable with
  `iptables -S DRAKVUF_ISOLATION` and removable in a flush.

Traffic touching no analysis VLAN matches nothing and `RETURN`s to
`FORWARD` untouched.

**Rule order is load-bearing.** The uplink `ACCEPT` sits *below* the four
RFC1918 and link-local `DROP`s. A LAN destination leaves via `xenbr0` like
any other, so an `-o xenbr0 -j ACCEPT` placed above them would accept
exactly the traffic they exist to block.

### The chains are never empty, not even while they are replaced

A clone can be running while the script is: beside an operator's re-run, or
left behind by a daemon that died. The script therefore collects the rules of
`DRAKVUF_ISOLATION` and `DRAKVUF_INPUT` and hands both to the kernel in one
`iptables-restore --noflush`, which takes effect as a whole or not at all, and
leaves every chain it does not name alone: the per-VLAN ones of running jobs go
on. The two IPv6 chains go the same way.

Until 2026-12-29 each chain was flushed and refilled with one command per rule.
`DRAKVUF_INPUT` was without its final `DROP` for some 25 commands, a clone's
packet met `INPUT`'s policy, `ACCEPT`, in that time, and a connection opened
then stayed allowed afterwards by the `ESTABLISHED` rule.

**A run that fails leaves both chains denying**: the `EXIT` trap puts a `DROP`
for the analysis interfaces at the head of each, in front of what is there. It
does not flush, because `DRAKVUF_INPUT` also keeps the responders' ports from
the LAN. That cuts the network of any clone mid-analysis, which is the intended
trade: a half-provisioned network that looks like it works is the failure mode
this script was rewritten to stop having. The next run that succeeds replaces
the chains and so removes the two rules.

**What a dead daemon left running is ended first.** `sandboxd` destroys every
clone it finds before it calls the script (`sweep.end_clones`), and so also on a
start that ends there because the script fails. Until 2026-12-29 the sweep came
after the script, and on a failed start not at all: the clones went on with
nobody watching them.

### Every clone's isolation is asked for before its network is set up

The script runs once, when the daemon starts, and the daemon runs for weeks. An
`iptables -F` in between, by hand or by a program, leaves the policy, `ACCEPT`,
and FakeNet's default configuration does exactly that (TROUBLESHOOTING, "Every
`DRAKVUF_*` chain vanished and clones are running unfiltered"). A job with the exit `offline` installs no rule of
its own, so nothing failed.

`egress.isolation_missing` therefore asks `iptables -C` for the jump into each
chain, the rule that ends it, the jumps on to the per-job chains and the source
check in `raw`, and the same for IPv6 unless the kernel has it switched off. One
rule that is not there, or a question that gets no answer, fails the job with the
rule's name, before the sample is in the guest. Not every rule is asked for: a
chain is loaded as a whole, so one that has its last rule had the others too.

What it does not see: a flush **during** a run, and a rule that another program
puts in front of the jump. Nothing is repaired from there, because what removed
the rules may do it again; a restart of `sandboxd` installs them.

### Why IPv6 is dropped outright

Everything except the last row is `iptables`, and `iptables` is IPv4 only.
Without the v6 chains the entire posture is bypassable — and not
theoretically. Dom0's own VLAN gateway interface carries an IPv6
link-local address:

```text
xenbr1.1@xenbr1  UP  172.16.1.1/24  fe80::f4f1:81ff:febf:3b4a/64
```

So a sample that re-enables IPv6 on its interface — `ip link set eth0
down; ip link set eth0 up` regenerates a link-local — reaches Dom0 over v6
with nothing filtering it. `DRAKVUF_INPUT` would never see the packet.

Measured on an analysis clone on 2026-08-11: IPv6 was unreachable
(`::1 dev lo` the sole route, `ping6: Network is unreachable`) **only
because the preconfig stage's `ip addr flush dev eth0` had wiped the
link-local**. That is an accident of configuration order, not a control,
and a sample can undo it. Still an accident: `sandboxd/guests.py:424`
issues the same flush, so the blanket v6 DROP remains the only control.

Blanket DROP rather than mirroring the IPv4 rules: the guests have no IPv6
uplink to preserve, and the v6 equivalents of the RFC1918 blocks
(`fc00::/7`, `fe80::/10`, `2000::/3`) add up to everything anyway. No
`ESTABLISHED,RELATED` exception either — unlike IPv4, nothing needs to
reach a clone from Dom0 over v6.

If `ip6tables` is unavailable, `network-setup.sh` **fails** rather than
proceeding, unless IPv6 is disabled kernel-wide — in which case there is
nothing to filter and it warns instead. Silently having no v6 filtering is
the defect the section exists to prevent.

Blocking RFC1918 costs no Internet access: a clone's default route points
at its own gateway on the analysis VLAN, and Dom0 resolves the next hop
from its own routing table, so the clone never addresses the LAN gateway.
`172.16.0.0/12` covers the analysis subnets too, so clone-to-clone is
denied by destination as well as by interface.

Blocking Dom0 costs the pipeline nothing either — ARP is L2 and unfiltered,
addresses are static so no DHCP is needed, the resolver is `1.1.1.1` and
therefore forwarded rather than local, and both sample delivery and tracing
are VMI operations with no network path (issue #4 removed the last one when
it replaced Apache/HTTP delivery with `injector -m writefile`).

Chains rather than loose rules for three reasons: replacing a whole chain makes
re-running idempotent by construction, `iptables -S DRAKVUF_ISOLATION`
shows the whole containment posture as a unit, and undoing it is three
flushes rather than a hunt through chains other tools also write to.

> **How not to check containment (observed 2026-08-20).**
> `iptables -S FORWARD | grep -c xenbr1` returns 0 on a correctly contained
> host and cannot answer the question at all: the per-VLAN rules live *in*
> `DRAKVUF_ISOLATION`, and `FORWARD` holds only the jump to it. Any
> containment check must name the chain — `iptables -S DRAKVUF_ISOLATION` —
> or it will read a working posture as an absent one. Containment itself was
> re-verified correct on that date: 9 rules, correct order, terminal in both
> directions.

This is the source of the `172.16.<VLAN>.1` gateway value `sandboxd`'s
preconfig stage gives each clone, and of the `xenbr1.<vlan>` interface name
`sandboxd/clone.py` attaches clones to and `guests.argv_tcpdump` captures
on.

**It does not create `xenbr1`, despite being the file named
`network-setup.sh`.** It calls only `modprobe`, `ip` and `iptables`; the
OVS bridge itself comes from a separate one-time install step,
`ovs-vsctl add-br xenbr1`
(`docs/drakvuf-on-xen-nested-within-proxmox.md`). It now checks for the
bridge and fails with a message naming that step, rather than configuring
VLAN sub-interfaces on a bridge that does not exist.

### What DRAFT-028 did not close

- ~~**No terminal policy is set on `FORWARD` or `INPUT` themselves.**~~
  **Closed 2026-08-12 by DRAFT-029** — and by making the chains terminal
  rather than by setting a policy, which is a different answer to the same
  question. See "Why the chains are terminal" above.
- ~~**Containment is still unverified by a live test.**~~ **Largely closed
  2026-08-11 by DRAFT-028's own deployment**, which produced the nine-row
  connectivity matrix with per-rule packet counters
  (`docs/checklists/android.md` §1.3, transcript in
  `docs/runbooks/04-deploy-network-isolation.md`). Measured on Ubuntu clones,
  which transfers — the rules match on interface, not on anything
  guest-specific. What does not transfer is the guest's *reaction*: Android
  probes connectivity and may mark the network unvalidated when it cannot
  reach its gateway, which Ubuntu never checks. That single Android clone
  boot is all DRAFT-013 still is.
- **`DROP` everywhere means a clone sees timeouts**, where a real host on a
  real network would answer with RST or ICMP unreachable. A black-holing
  firewall is itself a sandbox signal; revisit under the anti-evasion work.

## Confirmed defect: guest DNS never resolved (fixed 2026-08-09)

The Ubuntu preconfig script wrote `nameserver 172.16.<vlan>.1` into the
clone's `/etc/resolv.conf` — the clone's own gateway, a Dom0 address.
**Nothing has ever listened on port 53 there.** `network-setup.sh` sets
`ip_forward` and a `MASQUERADE` rule but starts no resolver and installs
no DNAT, so a query to that address is delivered to Dom0's INPUT chain
and answered with ICMP port-unreachable rather than forwarded.

Guest name resolution therefore failed on every analysis run to date. It
went unnoticed because the only evidenced runs fetched by IP
(`http://172.16.1.1/<sample>`) and never resolved a name. The practical
cost is analysis fidelity, not containment: a sample that resolves a C2
domain died at its first lookup, and the pcap recorded a few unanswered
queries and nothing else.

Since 2026-08-09 the resolver is configurable per guest, defaulting to
`1.1.1.1` — now `GuestPaths.nameserver` in `sandboxd/guests.py`, formerly
`GUEST_NAMESERVER` in the per-OS env file. That is
consistent with the posture the lab already had — `network-setup.sh:139`
NATs every clone to the uplink, so clones already had unrestricted
outbound IP access, and refusing only DNS was a broken resolver rather
than a control. It is **not** egress control.

> Both caveats that used to close this paragraph are now discharged. The
> inter-clone `FORWARD` `DROP` rule was fixed and measured in DRAFT-028
> (2026-08-11), made terminal in DRAFT-029 (2026-08-12), and clone
> containment was verified against an Android guest in DRAFT-013
> (2026-08-14, `docs/runbooks/06-verify-android-isolation.md`).

**It costs no visibility — on Ubuntu.** `sandboxd` captures the clone's
entire `xenbr1.<vlan>` sub-interface and DNS is plaintext UDP/53 there, so
every query and answer is in the per-sample pcap whichever resolver serves
it.

### This does not hold on Android 14

**Measured 2026-08-14**, and it is the one place where a shared design
assumption breaks on a per-OS basis.

Android 9 and later default `private_dns_mode` to `opportunistic`: the
resolver probes whether the configured server supports DNS-over-TLS on port
853 and silently upgrades when it does. **`1.1.1.1` supports DoT.** On a
clone left at the default, the capture carried a completed TLS session —
probe, handshake and a 3263-byte certificate chain — rather than queries:

```text
16:35:23.917190 IP 172.16.1.2.32922 > 1.1.1.1.53: 24543+ AAAA? WqVk6n-dnsotls-ds.metric.gstatic.com. (54)
16:35:23.810620 IP 172.16.1.2.41640 > 1.1.1.1.853: Flags [S], seq 2299661284 ...
16:35:23.816160 IP 1.1.1.1.853 > 172.16.1.2.41640: Flags [P.], seq 1:3264 ... length 3263
```

`WqVk6n-dnsotls-ds.metric.gstatic.com` is Android's DoT capability probe.
Only after `settings put global private_dns_mode off` did the capture show
plaintext 53 alone.

**The failure mode is the dangerous kind: silent.** Nothing errors, the guest
resolves names normally, the pcap is written, and the analyst gets TLS to
`1.1.1.1:853` where they expected the domains a sample looked up.

**Mitigation today** is per-clone and belongs to the guest: the Android
preconfig path sets `private_dns_mode off` (DRAFT-016). The parity matrix in
`docs/checklists/android.md` records it as a required step, not an optional
one.

**The alternative is a Dom0-side control** — drop outbound 853 on the
analysis VLANs in `network-setup.sh`, so the opportunistic probe fails and
Android falls back to plaintext without needing any guest cooperation. That
is the more robust answer, because it does not depend on a guest-side command
succeeding, and it would cover a *sample* that configures DoT for itself,
which the guest-side setting does not. It also affects all three OS families
and changes the egress posture, so it needs its own issue and review. **Not
proposed here.**

Ubuntu and Windows are unaffected as written: neither has an equivalent
opportunistic-DoT default, and Ubuntu's resolver was measured on plaintext 53
throughout.

Android carried the same dead assumption one layer deeper, baked into the
golden image: §1.4 of `docs/checklists/android.md` DNATs all in-guest DNS to
`172.16.10.1:53`, where nothing listens either.

**Fixed 2026-08-11 (issue #7).** The Android golden VM was reinstalled and
`android_sandbox` rebuilt from it; `iptables -t nat -L OUTPUT` was empty on
the new image and the DNAT was deliberately not re-applied. The template now
carries **no resolver configuration at all**, which is the intended end
state rather than a gap: per-clone resolver configuration belongs to the
preconfig stage at analysis time, and applies to Android exactly as it does
to Ubuntu. Baking a resolver into a saved image would put a
containment-relevant value where no per-OS config could override it.
DRAFT-016 owns writing that step.

The §1.4 command block is annotated in place rather than edited — it is
dated evidence of what was done on 2026-08-06.

### Why `1.1.1.1` is expected to survive the simulated modes

A public resolver address here is not a placeholder to be swapped back
later. The candidate tool for `simulated` / `controlled-internet` is
[FakeNet-NG](https://github.com/mandiant/flare-fakenet-ng), and it fits
this topology without changing the guest's configuration:

- Its **MultiHost** mode "simulate[s] the Internet by acting as the
  gateway for another machine"
  ([`docs/internals.md`](https://github.com/mandiant/flare-fakenet-ng/blob/master/docs/internals.md)) —
  Dom0-side, with no in-guest agent, which is what keeps DRAKVUF's
  agentless design intact. MultiHost is **Linux-only**, and Dom0 is
  Linux; Windows supports SingleHost only, so the guest OS is irrelevant
  to this choice.
- Redirection is an `iptables` `REDIRECT` rule in the `PREROUTING` chain
  (`LinuxRedirectNonlocal`), so it captures traffic addressed to **any**
  destination IP, not just to the gateway. The README's own worked
  example is traffic "destined to an external host IP address 1.1.1.1".
- A clone's default route already points at `172.16.<vlan>.1`, so its
  packets transit the prospective FakeNet host regardless of the address
  they carry.
- Its `DNSListener` "replies to A records with either a local machine's
  IP address or a configurable address in the `DNSResponse` setting"
  ([README](https://github.com/mandiant/flare-fakenet-ng/blob/master/README.md)).

So when a responder lands on the gateway, queries aimed at `1.1.1.1` are
intercepted with no edit to `GUEST_NAMESERVER`. This needs no follow-on
issue of its own: it is part of implementing the modes above, and until
then the pcap already records what was asked and what came back.

`xenbr0` is the uplink/production bridge; `xenbr1` is the analysis bridge
(see `CLAUDE.md`'s naming tables). Golden VMs use `xenbr0` directly (see
`misc/ubuntu.cfg`, `misc/android.cfg` — both `vif = [ 'type=ioemu,model=e1000,bridge=xenbr0' ]`,
no VLAN, no `vif-openvswitch` script); sandbox VMs use `xenbr1` with the OVS
vif script (see `misc/ubuntu_sandbox.cfg`, `misc/android_sandbox.cfg` —
`bridge=xenbr1`).

## Closed: Android tolerates the isolation rules (measured 2026-08-14)

*(Corrected twice. On 2026-08-12 this section was retitled from "Android
network isolation is unverified", because §1.3's table had been filled the
day before by DRAFT-028's deployment. **Closed 2026-08-14** by DRAFT-013 —
`docs/runbooks/06-verify-android-isolation.md`. The narrowed gap described
below is answered, and the answer is at the end of the section.)*

`docs/checklists/android.md` §1.3's isolation table is **complete** — nine
rows with measured results and per-rule packet counters, transcript in
`docs/runbooks/04-deploy-network-isolation.md`. The mechanism is verified, and
it verifies for all three OS families at once: `network-setup.sh` matches on
interface (`-i`/`-o xenbr1.+`), not on anything guest-specific.

What remains is narrower and is the whole of DRAFT-013. The measurements
were taken on **Ubuntu** clones. Android performs connectivity probing and
may mark a network unvalidated when it cannot reach its gateway — which it
now cannot, since `DRAKVUF_INPUT` drops clone traffic to Dom0 and the
gateway is deliberately not pingable. Ubuntu never checks. One Android
clone boot answers it.

### The answer: it probes, it is refused, and it does not care

One Android clone was booted on `xenbr1.1` under the current rules on
2026-08-14. **The posture survives contact with a guest that actively
validates its network**, and the evidence is more useful than a simple pass:

- **Android did probe the gateway.** `DRAKVUF_INPUT` counted **10 packets
  dropped**, and the pcap identifies them as ICMP echo requests to
  `172.16.1.1` at 16:44:13 and 16:44:14. No replies.
- **It validated the network anyway.** Android reported "Internet through
  Ethernet", raised no captive-portal notification, and a browser loaded a
  public page.

That combination — probed, refused, unbothered — is the strongest of the
three possible outcomes. It means the posture is **robust rather than
lucky**: it does not depend on Android happening not to look. **No
ICMP-to-gateway exemption is needed**, so the `DRAKVUF_INPUT` blanket drop
introduced by DRAFT-028 stays closed for all three OS families.

The mechanism the prediction rested on is confirmed too. ARP/NUD is L2 and
unfiltered by `iptables` — Dom0 answered the clone's ARP for `172.16.1.1`,
which is the only way the clone could then route to `1.1.1.1`. This is the
same property DRAFT-028 relied on when it concluded that blocking clone→Dom0
traffic costs the pipeline nothing.

**IPv6 is a second confirmation.** `DRAKVUF_INPUT6` counted 8 dropped router
solicitations to `ff02::2`, retried unanswered from 16:14 to 16:31. Android
obtained no IPv6 address and still validated the network, with no visible
complaint — so the blanket v6 DROP described above costs nothing on the OS
most likely to object to it.

One caveat worth carrying: a restored clone boots holding the **golden VM's**
LAN identity until the preconfig stage runs, and spends its first seconds
ARPing for a residential gateway on the analysis VLAN. Containment held —
that traffic reached nothing — but it is noise in every Android pcap and a
window in which the clone is not yet configured. Detail and evidence in the
runbook's finding F4; the fix belongs to DRAFT-015/016.

Non-benign sample execution with networking remains gated, but on
DRAFT-022 rather than on this — see roadmap risk #13.

## Proposed containment design (not yet implemented)

> **Where the exit-provider material lives.** Which host carries analysis
> egress, what each one's acceptable-use policy permits, and the correspondence
> that establishes it are **not in this repository** — see `private/README.md`.
> That is a publication decision, not a secrecy one: this document is intended
> to be public and the *mechanism* below belongs in it, while analysis of the
> operator's own liability and commercial intent do not. Do not restate them
> here; point at them.

### Partly built, 2026-08-31 — DRAFT-057 Phase 1

The mode *framework* exists and two modes work. Recorded here rather than in
the list below, which describes what was proposed and is kept for the rest.

| Mode | State |
|---|---|
| `offline` | **Built, and it is the absence of a rule** rather than a rule |
| `direct` | **Built**, host-gated behind `SANDBOXD_ALLOW_DIRECT=1`, never offered in the UI |
| `simulated` | **Rules built.** Needs FakeNet-NG installed, patched and running; withheld automatically if not — see Phase 3 below |
| `tor` | **Built.** One tor for each VLAN, from `automation/drakvuf-tor@.service` and `automation/torrc`; withheld automatically if none is up |
| `routed` | **Rules built, routing not.** Fails closed today because nothing routes a VLAN into a tunnel. Design: [`routed-egress.md`](routed-egress.md) — Phase 4 |

What changed in `network-setup.sh`: the unconditional `MASQUERADE` in
`DRAKVUF_NAT` is gone, and `DRAKVUF_ISOLATION`'s wildcard
`-i xenbr1.+ -o xenbr0 -j ACCEPT` is now `-j DRAKVUF_EGRESS` — a chain this
script creates **empty and never flushes**, because flushing it on a re-run
would cut the network of every clone then under analysis. `sandboxd` fills it
per job with a VLAN sub-chain pair and empties it at teardown; the startup
sweep clears any **per-VLAN** rules a dead process left behind.

The qualifier matters, and its absence was a real defect. The legacy
`network-setup.sh <n> direct` path writes a *wildcard* pair — `-i xenbr1.+ -o
xenbr0 -j ACCEPT` plus a matching `MASQUERADE` — that names no VLAN, so no
per-VLAN delete could match it and nothing removed it. One `ALLOW_DIRECT=1`
run of the old launcher therefore granted egress for the host's whole
uptime, and every later job used it, including jobs recorded and
reported as `offline` — which install no rules at all and so had nothing that
could collide with the leftovers. Two things now remove it: the `offline`
branch of `network-setup.sh` (by exact spec, never a flush, so live clones'
per-VLAN jumps survive) and `egress.argv_revoke_blanket` from the startup
sweep. `direct` is per-invocation again, which is what it always claimed to
be.

The clone-to-clone rule changed shape with it, from `! -o xenbr0` to
`-o xenbr1.+`. The old form meant "leaving by anything other than the uplink",
which is correct only while the uplink is the single way out — with a tunnel
interface in play it would drop exactly the traffic `routed` exists to permit.
Nothing is lost: clone-to-clone is still denied twice (by interface here, by
the `172.16.0.0/12` destination rule below), and egress by an unauthorised
interface is denied by the chain being terminal.

**A mode a host does not declare cannot be chosen.** The host reports its exits
at registration; the platform offers that set and nothing else. There is no
rule about `direct` in the API — it is unreachable purely because an
unconfigured host never declares it, which is what stops the two from falling
out of step.

**Which host carries `routed` traffic is not in this repository** — see
`private/README.md`. The mechanism is public; the provider relationship is not.

#### `tor` redirects; it does not forward

Worth stating separately because it is the part that surprises people reading
the chains. `tor` installs no `FORWARD` accept and no `MASQUERADE`. A
`REDIRECT` in `nat PREROUTING` rewrites the destination to the clone's **own
gateway**, so the packet stops being transit traffic and becomes traffic
addressed to Dom0 — delivered to `INPUT`, where a per-VLAN sub-chain admits it
on the two ports of **that VLAN's own tor**, 19000 plus the VLAN (TCP) and 19500
plus the VLAN (DNS), and drops the rest.

Three things follow, and all three are wanted:

- **The guest is not reconfigured.** It keeps `1.1.1.1` and its real
  destination addresses; the rewrite happens underneath it. Same property
  `networking.md` already reasons through for FakeNet, and it is what keeps
  the agentless design intact.
- **UDP other than 53, and ICMP, die in `DRAKVUF_ISOLATION`'s terminal DROP**
  with no rule needed. Not a gap — Tor carries TCP only, so forwarding them to
  it would make a sample hang instead of fail.
- **The onion range overlaps a rule that drops it, harmlessly.** `torrc` maps
  `.onion` names into `10.192.0.0/10`, which sits inside the `10.0.0.0/8` this
  chain drops as RFC1918. `nat PREROUTING` rewrites the destination before
  `FORWARD` is consulted, so the packet never reaches that rule. Written down
  so nobody "fixes" the overlap.

`TransPort` and `DNSPort` bind `0.0.0.0`: a `REDIRECT` targets the address of
the interface the packet arrived on, which does not exist before
`network-setup.sh` has run, and a tor that cannot bind does not start.
`network-setup.sh` therefore **drops the ports of every VLAN's tor arriving on
any interface that is not an analysis VLAN**, as the first rules in
`DRAKVUF_INPUT` after a `RETURN` for loopback. Without those rules this host is
an open proxy for anyone who can reach it. It drops 9040 and 9053 too, the
ports of the one tor of before 2026-12-25, for a Dom0 where that still runs.
Until 2026-11-04 the drop named the uplink bridge alone, so an interface added
later, a tunnel or a second NIC, would have reached the listeners (review L-2).

**What a clone sends has a limit in these two modes as well** (2026-12-29):
`RESPONDER_RATE`, 6 MB/s for all its connections together, the figure the
forwarding modes have. It is the first rule of the job's `INPUT` chain, and
`DRAKVUF_INPUT` jumps there before it lets the packets of open connections in.
Before, that accept came first: the limits on new and on parallel connections were
the only ones a clone met, and what it sent on an open one had none. TCP sends
again what is dropped, so an upload takes longer and arrives whole.

#### `tor`: one process for each VLAN

Since 2026-12-25. **Tested in a VM with real tor processes (0.4.9.11), the
shipped unit, rules and `sandboxd/tor.py`, and two network namespaces for the
clones, without a connection to the Tor network.** Before: a clone connected
through the address another one's lookup had made. After: 44 checks, none
failed. Not yet run with a real clone and the real network.

tor answers a lookup of a `.onion` name with an address from `10.192.0.0/10`
and maps that address back to the name for whoever connects to it. The map
belongs to the process. Measured with tor 0.4.9.11 in a VM on 2026-12-24, with
two clones on one tor: the second one's connection to an address the first had
been given was rewritten to the first one's name and held open, a free address
was refused at once, and `NEWNYM`, a reload and the end of the first job left
the entry where it was. So a job could connect to what another job had looked
up, and could tell which addresses were in use. (It could not read the name: a
reverse lookup had no answer.) Stream isolation separates circuits, not the
map, so the process is the only border there is.

**The life of a VLAN's tor.** `drakvuf-tor@<vlan>.service` is run by systemd and
restarted by `sandboxd` (`sandboxd/tor.py`):

| When | What | Who waits |
|---|---|---|
| the daemon starts, after the sweep | every VLAN's is restarted. A daemon that died left its last jobs' names behind, and nothing says where | the start, 1 restart per VLAN |
| a job asks for `tor` | its VLAN's is used as it is if it was restarted in the last half hour, nobody used it since, and it listens. If not, it is restarted first | the job, before the guest's network is configured |
| that job's clone is gone | restarted, before the VLAN is given back. Not after a job in another mode | the job, before it collects its results |

A restart returns when tor has its ports open and one lookup of an ordinary name
was sent to it, without which a refused connection ends it (TROUBLESHOOTING,
"tor dies with signal 11"). tor then connects to its network
by itself, while the next clone is made, and holds a connection that comes
sooner. How long that takes with the kept directory is **not measured**; tor
gives a held connection 120 seconds. The half hour is because tor gives up its
circuits after an hour without traffic, and a clone then waited two minutes
(TROUBLESHOOTING, "A `tor` clone's first connections hang").

**Its ports are closed to the LAN before they open** (on Dom0 since 2026-12-30:
from another machine of the LAN they gave no answer, and a Windows clone's
traffic went through its tor as before). Each tor listens on 0.0.0.0, and `network-setup.sh`, which drops what
comes to those ports from anywhere but a clone, is run by `sandboxd` only: a tor
that `make sandboxd` or an operator started first was an open proxy until then.
The unit now runs `automation/tor-ports.sh` before each start. It keeps the same
rules in a chain of its own, `DRAKVUF_TOR_PORTS`, at the head of `INPUT`, and a
clone's packets pass through it untouched. If it fails, the tor does not start.

**When a restart fails**, the VLAN has no tor until one works. The process may
still run and listen, with the last job's names in it, so that it answers is
not enough. The next job that asks for `tor` gets another VLAN if one is free,
and otherwise tries the restart again. If that fails too it runs `offline`, and
its page says why. No VLAN is ever sent to another one's tor: the ports come
from the VLAN's number, and the check at the launch asks about that VLAN only.
The other modes go on working on the VLAN.

**What the exit list says.** `tor` is offered when at least one VLAN's tor could
be restarted and listens. A Dom0 that has only the one tor of
before (`tor.service`, port 9040) does **not** offer `tor`; the log has
`Unit drakvuf-tor@1.service not found` and says that `make sandboxd` installs it.

**Which ports a clone can reach.** Every TCP connection and every datagram to
port 53 is redirected to its own tor, whatever address it was for. A datagram to
another VLAN's DNSPort is not redirected and dies in the VLAN's `INPUT` chain,
which names its own two ports and ends in a `DROP`.

**Memory.** 256 MiB each and no swap; the unit has the arithmetic. A clone that
fills its tor's map ends its own tor and no other's. systemd starts it again,
empty, and the report's list of what is incomplete says that connections were
lost. The limit on new connections does not prevent it, because many queries
from one UDP port are one connection to the kernel.

**Disk and the tor network.** The `DataDirectory` (`/var/lib/drakvuf-tor/<vlan>`)
is kept over a restart: the consensus, the relay descriptors and the choice of
guards. So a restart downloads nothing that is still valid, and each VLAN costs
one tor client's directory traffic and disk space, some tens of MB (**not
measured**). The map is not in it.

**A unit of our own, not the distribution's `tor@.service`.** Its instances are
part of `tor.service`: a restart, a reload by logrotate or an upgrade of that one
reaches all of them, in the middle of jobs. Each also needs a system user that
`tor-instance-create` has to make first. (From Debian's packaging, not read on
Dom0.) `make sandboxd` stops and disables `tor.service`, which nothing uses any
more.

**Limits.** All instances run as `debian-tor`, so a clone that took over its tor
could reach the other tor processes, as it could reach everything while there
was one.

#### `simulated` — DRAFT-057 Phase 3

Structurally identical to `tor`: redirect, never forward, so the same three
consequences above hold unchanged. Only the destination differs — every TCP
port and every UDP port except 53 goes to FakeNet-NG's proxy listener on
38926, and UDP/53 goes straight to its DNS listener on 5300.

The clone still addresses 53; only the redirect's target moved, because
`systemd-resolved` holds 53 on Dom0 and FakeNet's DNS server sets no
`SO_REUSEADDR`, so it loses the bind — and a listener that cannot start exits
the whole process. The replacement sits below `ip_local_port_range` so that
Dom0's own outbound connections cannot be holding it at launch, which would
make the same failure intermittent. FakeNet's proxy port, inherited from
upstream at 38926, *is* inside that range; it has not bitten and is written
down in `config.py` so it is looked at before a config error is assumed.

Everything through one proxy port rather than a rule per protocol is
deliberate. The proxy identifies the protocol from the **content** and hands
off internally, so one rule covers whatever port a sample picks, including the
unusual ones. Enumerating 80, 443, 25, 21, 110, 6667 in our chains would be a
second copy of a list that lives in `automation/fakenet.ini`, free to drift,
with "the sample's traffic went unanswered" as the only symptom.

**Bytes no listener recognises are read and not answered** (2026-11-14).
They end at FakeNet's raw listener, which upstream makes an echo server: a
loader that asked its server for a payload got its own 40-byte request back,
wrote it into a memfd as the payload and waited for the rest (job `fca804a4`,
Snowlight, 2026-11-13). `Custom:` on both raw listeners names
`automation/fakenet-custom.ini`, whose handler
(`automation/fakenet_raw_silent.py`) reads until the sample closes or the
listener's timeout and sends nothing. Run against the pinned `RawListener`
on 2026-11-14, outside Dom0: upstream returned the bytes on TCP and UDP, this
returned none. **Not yet deployed**: `make sandboxd` installs the two files.

Three things about the integration are not obvious from FakeNet's own
documentation, and each was found by executing runbook 13 step 6:

- **`DivertTraffic: No` is mandatory and unsupported.** Its diverter installs a
  blanket `PREROUTING` REDIRECT that would capture every analysis VLAN — a
  clone submitted as `offline` would be answered by the responder, silently,
  and the report would look like a working analysis. Turning it off is
  therefore not optional, and upstream v3.5 does not run that path: three
  unguarded `None` dereferences leave the responder listening and mute.
  `automation/fakenet-divert-no.patch` fixes them and explains why each
  matters.
- **The config file must be complete.** FakeNet merges nothing; `default.ini`
  is a fallback for when no `-c` is passed, not a base. A config with no
  listener sections starts a process that binds nothing and looks healthy.
- **Section order is behaviour.** With diversion off, the original destination
  port is unrecoverable, so the proxy's protocol detection scores on content
  alone — and `RawListener` returns a flat confidence of 1 for any bytes at
  all. It must come last, or it wins the tie against FTP and that protocol is
  quietly unreachable.

Its listeners bind `0.0.0.0` for the same reason tor's do, and cannot be told
otherwise: FakeNet overwrites every listener's address with one process-wide
value, and the setting that would restrict it to an interface is read only by
the diverter. `network-setup.sh` drops all of them off the analysis VLANs —
eleven ports and a range, against tor's two, with loopback let through first
because the proxy listener hands each connection to its protocol listener over
`127.0.0.1`. The DNS listener is the one that matters most: unguarded it is an
open resolver on the house LAN. Those rules come with `sandboxd`, which is started
by hand, and FakeNet starts at boot, so its unit has `IPAddressAllow=` for the
loopback and the clones' subnets and nothing else (2026-12-29).

**No listener connects to an address a sample names** (2026-12-29). FTP's active
mode did: PORT gives an address and a port, the server connects, and pyftpdlib's
check that it is the client's own allowed `127.0.0.1` and nothing else, because
behind the proxy that is every client's. On that address QEMU serves the consoles
of the running clones, without a password. Change 7 of the patch refuses PORT and
EPRT with the answer any other address got before.

No firewall rule stands behind the patch. FakeNet and sandboxd's own relay both
connect to those ports as root, and iptables' match on a unit's cgroup resolves
the path when the rule is added, so the rule would match nothing after the unit's
next restart, without a word. A user of its own for FakeNet, the known gap at the
end of `automation/fakenet.service`, is what makes such a rule possible.

**One FakeNet serves every clone, so it keeps nothing of a job** (2026-12-29). Its
FTP server had one root and one table of accounts for all: a directory or an empty
file that a sample made could be listed by the next one, and a user name that one
job had used was refused to the next with another password. Change 8 of the patch
gives each session its own accounts, accepts uploads and directories and keeps
none, and the unit has the root read-only and empties it when it starts. Restarting
FakeNet after a job, as `tor`'s processes are, is no way out: other jobs use it.

**And no job can use it up** (2026-12-29). What a client sent was held in memory
without a limit, every UDP datagram without an answer and every connection of a
destroyed clone kept a thread and a descriptor for good, and HTTP served one client
at a time. Change 9 of the patch bounds each of them, with the figures; the unit's
`MemoryMax=`, `TasksMax=` and `CPUQuota=` stand behind it, because reaching one of
those ends the responder of every job. What the log no longer has of a long upload
is in the capture. On the disk only the TLS certificates of the last 500 server
names stay (change 10); before, one stayed for every name any sample ever sent.

**HTTPS is refused by the sample, and that is disclosed rather than fixed.**
The proxy terminates TLS with a certificate minted from an ephemeral CA, so a
client that validates — most samples — answers with
`SSLV3_ALERT_BAD_CERTIFICATE` and its encrypted traffic never reaches a
listener. The exit therefore carries `tls-untrusted-cert`, and the report says
the encryption was refused instead of showing a sample that did nothing.

Installing the CA into the golden images would make HTTPS work and is
deliberately not done: a CA in the trust store is a permanently enumerable
sandbox artefact, and trading a disclosed limitation for a detection signal is
the wrong direction — particularly for the mode chosen by submitters who did
not want to touch the real Internet at all.

**The responder is probed at launch, not assumed.** `sandboxd` withholds the
mode when nothing accepts on 38926, and a job that asked for `simulated` runs
`offline` and says so in the report. A redirect to a closed port would give a
clone whose every connection is refused instantly, which reads as a sample
that tried to talk and got nowhere — worse than no network, which is at least
honest about itself.

---

Carried over from the brainstormed workstream list, for later design work,
not decided:

- Network modes: `offline`, `simulated`, `controlled-internet`.
- Default-deny; block management interfaces, RFC1918/home-LAN ranges,
  cloud metadata addresses, unintended IPv6 paths.
- Clone-to-clone isolation (the current per-VLAN `DROP` rule in
  `network-setup.sh` is the closest existing mechanism).
- DNS strategy, egress logging, connection/rate limits, emergency kill
  switch.
- Verification tests proving isolation *before* any Internet access is
  enabled for a given analysis.

## TLS visibility — confirmed gap, not solved

DRAKVUF's `tlsmon` plugin (source-verified, `src/plugins/tlsmon/tlsmon.cpp`
in `tklengyel/drakvuf`) hooks Windows `ncrypt.dll`/Schannel specifically —
it has no OpenSSL/BoringSSL hook path and does not work on Linux/Android
guests. Any TLS visibility for Ubuntu/Android analysis requires original
engineering (hypervisor memory scanning, or in-guest key logging — which
conflicts with the project's agentless design goal) or must be deferred.
Tracked as a research spike, DRAFT-023.

**With Windows a current target, that same finding reads the other way
round for the Windows pipeline: `tlsmon` is the one working TLS-visibility
path the project has**, not a plugin it cannot use. The constraint above is
a per-OS limitation of Ubuntu and Android, not a project-wide one — see
`docs/roadmap/project-roadmap.md` risk #4.