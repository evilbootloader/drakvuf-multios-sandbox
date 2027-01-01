# Verify and deploy: the platform without the Cloudflare tunnel

> **Status: PARTLY EXECUTED.** Part A ran in the development container on
> 2026-12-27. **Part B is Candidate**: nothing is deployed. Parked at the
> repository root until it has run, then filed as `docs/runbooks/NN-…`.

What it is and why: the head of `automation/web-front.conf`. How to use it:
README, "Reaching it from a browser".

---

## A. In the development container (2026-12-27)

nginx 1.26.3 from Debian 13's package, Garage v2.4.1 set up by
`provision.sh`, certificates from `issue-cert.sh`, the API with the unit's
options, and `web_sandbox`'s own nginx lines, on loopback addresses with the
name `sandbox.test`. Chromium signs in and submits a file:

| Page opened at | Upload goes to | Result |
|---|---|---|
| the API's port, store address with `:9000` (the reported setup) | `https://sandbox.test:9000` | blocked: `No 'Access-Control-Allow-Origin' header is present` |
| `https://sandbox.test:8000` | `https://sandbox.test` | blocked, and the page says to open `https://sandbox.test` |
| `https://sandbox.test` | the same origin | queued |
| `http://sandbox.test`, and `https://` with the address | sent to `https://sandbox.test` first | queued |
| `https://127.0.0.2`, with `SANDBOX_WEB` set to that address | the same origin | queued |

`conformance.py`: 33 ok, 0 unexpected, 0 skipped. A 300 MB file went through and
was admitted with the right SHA-256; nginx wrote none of it to its disk. Nine job
pages were open at once.

## B. On the deployment (Candidate)

The commit has to be pushed first: the platform checks it out from GitHub. No
job should be running, because the target restarts Garage, the API and nginx.

```bash
# DOM0 (Xen), as root. In Makefile.local, SANDBOX_WEB is the name browsers use and VMADDR is 192.168.1.12/24
cd /root/drakvuf-multios-sandbox && git pull --ff-only
```

Then the block of `docs/DEVELOPING.md`, section 5, which has to end with
`DEPLOYED to 192.168.1.12`. It asks whose platform it is, stops the API and runs
`make web_sandbox`, all at one address, and it goes no further after a failure.
It stops before it has changed anything if the platform names no host yet, if its
API uses another database, or if the commit brings a migration: what to do then is
below it.

Expect, near the end, `/healthz: 200`, `/api/v1/worker/claim: 404` and
`/analysis: 403`, each with `https://<SANDBOX_WEB>` before it. The target stops
if one is different.

Then from a machine on the LAN, with the tunnel stopped (`systemctl stop
cloudflared` on the platform) and the name leading to `192.168.1.12` there:

1. Import `/etc/sandbox_platform/tls/ca.crt` into the browser, or install a
   certificate of your own.
2. Open `https://<SANDBOX_WEB>`, sign in, submit a harmless file, and watch the
   job page follow it to its end.
3. Open the live console of a running job.
4. Start the tunnel again, if you keep it, and submit once through it.

```
EVIDENCE B                                                        (not run)
```
