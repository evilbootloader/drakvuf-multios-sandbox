# tls — the internal CA

Issue #46 (DRAFT-046). Certificates for the **LAN** links between Dom0 and
the platform, and for the browser's way in on 443 unless you bring your own.

## What this covers, and what it does not

| Connection | Secured by |
|---|---|
| Browser → web front on 443 (UI, API and store) | This CA's `sandbox_web`, so the browser has to import `ca.crt`; or the operator's own certificate (README, "Reaching it from a browser") |
| Browser → Cloudflare Tunnel, where there is one | Cloudflare's certificate — **not this CA** |
| Web front, tunnel → API and store, on the platform itself | **This CA. Server cert** |
| **Dom0 → API** | **This CA. Server cert, and the host's bearer token. No client certificate** |
| **Dom0 → object store** | **This CA. Server cert + presigned URL** |
| API → Postgres | Unix socket, peer auth — no TLS, no network hop |

Three certificates, all of them server certificates, issued by
`make web_sandbox`:

| Name | Used by |
|---|---|
| `sandbox_web` | the API on 8000, and nginx's front on 443 unless you bring your own |
| `s3bucket_web` | nginx in front of the object store on 9000, and the installers' mirror on 9100 |
| `dom0-lab` | nothing. `make sandboxd` copies it to Dom0, and `SANDBOXD_CLIENT_CERT` names it |

**The worker channel is one factor on the LAN**, since 2026-09-15 (runbook 17
step 11): the token. Until then a second listener on 8443 asked Dom0 for a client
certificate as well. The API on 8000 asks for none, so whoever holds a host's
token can use the channel from anywhere on the LAN; `create_worker.py --rotate`
is what takes it away from them.

## The rule that matters

**The CA root key never goes on the platform container, or on Dom0.**

A CA mints identities. An attacker holding this key can issue themselves a
server certificate for the platform's name, which Dom0 and every browser that
imported `ca.crt` believe: Dom0 then hands its worker token to them, and a user
their password. That turns a credential theft into an identity forgery, and
grows the blast radius of a platform compromise from "the credentials that host
holds" to "any identity in the system, including ones not yet issued".

Kept off those hosts, a compromise gets the certificates already there and
cannot produce more, and revocation stays possible from a machine the
attacker does not control.

`init` refuses to run somewhere that looks like the platform. That is a
heuristic, not a proof — the rule is yours to keep.

## Custody

- `ca/ca.key` — **the secret.** Workstation or an encrypted volume. Back it
  up somewhere that is not the platform; losing it means reissuing all three
  certificates and reinstalling the trust anchor on Dom0.
- `ca/ca.crt` — the trust anchor. Public. Copy to the platform and to Dom0.
- `ca/<name>.key`, `ca/<name>.crt` — issued material. Copy the pair to the
  host it belongs to and nowhere else.

**A platform built by `make web_sandbox` has no workstation in the loop**, so
the target makes the CA on the DomU (`CA_ALLOW_HERE=1`), issues the three
leaf certificates and then **destroys `ca.key` there** (2026-11-03; until then
it stayed on the DomU, owned by the API's user, which this section forbids).
On such a platform the root key exists nowhere: a renewal, or a fourth
certificate, is a new CA — `rm -r /etc/sandbox_platform/tls`, `make
web_sandbox`, then `make sandboxd` to put the new `ca.crt` on Dom0. The leaves
last 825 days, so that is a rare event, and it costs less than a root key
living beside the service it signs for. Any later run of the target that finds
a `ca.key` on the platform stops and says how to remove it.

**Nothing under `ca/` is tracked.** `.gitignore` covers `*.key` and `*.pem`
repository-wide; `tls/ca/` is ignored outright so a stray `.crt` cannot be
committed either.

## Use

```bash
./issue-cert.sh init                              # once, ever

# <name>: what browsers use, SANDBOX_WEB. <address>: the platform's, VMADDR
./issue-cert.sh server sandbox_web  <name> <address>
./issue-cert.sh server s3bucket_web <name> <address>

./issue-cert.sh verify sandbox_web
```

`./issue-cert.sh client <host>` still issues a client certificate, for a listener
that asks for one. None does today.

Server certificates always gain `127.0.0.1` and `localhost` on top of the
SANs given, because `cloudflared` reaches its origins over loopback and the web
front checks the API's certificate for the name `localhost`.

## Things that are deliberate

**IP addresses go in the SAN, never only the CN.** Modern clients ignore the
common name entirely. A certificate for `192.168.1.10` with the address only
in CN fails verification with an error that does not mention the reason, and
the temptation is then to disable hostname checking — which discards the
verification altogether.

**Server and client certificates have disjoint extended key usage.** One
valid for both roles could authenticate *to* the service it also identifies.
Asserted by `platform/tests/test_tls.py`.

**A client certificate's CN would be decoration.** If a listener ever asks for
one again, it is a transport gate and not an identity source: the bearer token
says what a caller may do, and `lease_owner` bounds which jobs it may touch. Do
not derive worker identity from the subject without redesigning the
authorisation that depends on it.

**825 days for leaf certificates.** The ceiling public CAs enforce, adopted
here so the habit matches the constraint you would hit anywhere else. Longer
would work internally and would mean the renewal step is forgotten for years.

**There is no `dhparam.pem`, and adding one would do nothing.** Forward
secrecy comes from the protocol: TLS 1.3 removed static RSA key exchange, and
TLS 1.2 negotiates ECDHE by default. `openssl dhparam` supplies parameters
for *finite-field* DHE, which 1.3 does not use and which nothing here enables.
The practice comes from nginx guides written when that was the live concern.
`test_the_key_exchange_is_ephemeral` asserts the property directly rather
than trusting the reasoning.

## Expiry is an outage

Manual issuance and no monitoring means the failure mode is the platform
stopping on a date nobody wrote down. `verify` prints `notAfter`; record it
somewhere it will be read.

Read from the platform on 2026-12-28:

```
CA             expires  2036-10-30
sandbox_web    expires  2029-02-04
s3bucket_web   expires  2029-02-04
dom0-lab       expires  2029-02-04
```