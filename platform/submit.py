#!/usr/bin/env python3
"""Walk the submitter side of the protocol. Uploads one file, analyses nothing.

Issue #36 (DRAFT-043). The counterpart to `fake_worker.py`: that one is Dom0's
half of the protocol, this is the browser's. Together they close the loop with
neither a UI (#38) nor a Xen host, which is what makes a platform fault
diagnosable on its own.

It is **not** a test client for the web page. It is the reference for what the
page must do, in the order it must do it -- create, upload, admit -- and it is
what a failing page gets compared against.

    python submit.py --api https://192.168.1.10:8443 --target-os ubuntu \\
        --file ./hello.txt --cacert ca.crt \\
        --cert fake-worker.crt --key fake-worker.key --watch

Through the Cloudflare tunnel instead of the LAN, which is the path a browser
takes -- no internal CA and no client certificate, because both ends present
public certificates and the identity is the Access token:

    python submit.py --api https://sandbox.evilbootloader.com \\
        --target-os ubuntu --file ./hello.txt \\
        --access-token "$(cloudflared access token -app=https://sandbox.evilbootloader.com)"

**The LAN invocation above also needs `--access-token` now** (issue #37).
`presigned_upload` always signs for the browser audience, so even an mTLS
submission gets an upload URL on the public hostname -- and since the object
store moved behind Access, reaching it needs a session. The upload therefore
leaves the LAN and comes back through Cloudflare. Picking the audience from how
the request arrived would fix that; it is a change to the route contract and is
not this issue's.

**Never point this at a real sample.** It uploads whatever it is given to a
store that a worker will fetch and execute.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import time

import httpx

from client_tls import ssl_context

# Must match enums.TERMINAL_STATES on the server, `interrupted` included --
# the SSE stream closes when it reaches one of these, so a client with a
# narrower set would report "closed before a terminal state" on a job that
# really had finished.
TERMINAL = {"completed", "failed", "rejected", "cancelled", "interrupted"}

#: Seconds to keep asking for an admission the server has no place for. The
#: upload waits twenty minutes for one (`S3_UPLOAD_TTL` and the sweep's margin).
ADMISSION_PATIENCE = 300


class Submitter:
    def __init__(self, api: str, cacert: str | None = None,
                 client_cert: tuple[str, str] | None = None,
                 access_token: str | None = None):
        self.api = api.rstrip("/")
        headers = {"cf-access-token": access_token} if access_token else {}
        # **The CSRF header, even though this is not a browser.** The jobs
        # router requires it on every unsafe method (see
        # `sandbox_platform/csrf.py`), and that requirement is attached to the
        # ROUTER so a route added later cannot forget it -- which means it
        # applies to this client too. Sending it is a one-line cost here; the
        # alternative is exempting a whole listener from the rule, which is the
        # kind of carve-out that quietly becomes the way in.
        #
        # It asserts nothing about this caller. What it proves is that the
        # request was composed deliberately rather than triggered by a page the
        # caller happened to be visiting, and that is as true of a command-line
        # tool as of the UI.
        headers["X-Sandbox-Request"] = "1"
        self.http = httpx.Client(base_url=self.api, timeout=60.0,
                                 headers=headers,
                                 verify=ssl_context(cacert, client_cert))
        # The object store stays a SEPARATE client, but it now carries the
        # Access token too (issue #37).
        #
        # It did not until 2026-08-24, when the store lived on its own
        # hostname outside Access and sending a session credential there would
        # have spent it on a server with no use for it. The store is now
        # path-routed under the API's own hostname, so it sits behind the same
        # Access application -- without the token, the upload gets a login
        # redirect rather than a 204.
        #
        # What it still must NOT carry is the client certificate. A browser has
        # none, and this script is the reference for what a browser does.
        self.s3 = httpx.Client(timeout=300.0, headers=headers,
                               verify=ssl_context(cacert))

    def create(self, target_os: str, filename: str, size: int,
               **launch: str | bool | None) -> dict:
        """Reserve a job row and get an upload capability for it.

        `size_bytes` is a declaration, not a measurement, and the server treats
        it as one: it signs the policy with min(declared, server cap), so
        under-declaring shrinks your own allowance rather than raising it.

        `launch` is the optional fields of `CreateJobRequest` by their own
        names; a None is left out, which the server reads as not asked for.
        """
        # The API requires both; no plugins means the guest's own set
        body = {"target_os": target_os, "filename": filename,
                "size_bytes": size, "plugins": [], "timeout": 120}
        body.update({k: v for k, v in launch.items() if v is not None})
        r = self.http.post("/api/v1/jobs", json=body)
        r.raise_for_status()
        return r.json()

    def upload(self, created: dict, path: pathlib.Path) -> None:
        """POST the file to the object store under the signed policy.

        The policy fields must precede the file part -- S3 stops reading at
        the file, so anything after it is not seen. httpx emits `data=` before
        `files=`, which is the order that matters here.
        """
        r = self.s3.post(
            created["upload_url"],
            data=created["upload_fields"],
            files={"file": (path.name, path.read_bytes())},
        )
        if r.status_code not in (200, 201, 204):
            raise SystemExit(f"upload rejected: {r.status_code}\n{r.text[:800]}")

    def admit(self, job_id: str) -> dict:
        """Tell the API the object is there, which is where admission happens.

        Everything that decides whether this job is analysable runs now, on the
        server, against the stored object rather than against anything the
        client said: real size, SHA-256, libmagic type, and the ETag that later
        proves the bytes did not change between admission and execution.

        The server reads the whole object for that, so it does few at a time:
        a 429 or 503 with Retry-After left the job as it was, and is asked
        again for as long as ADMISSION_PATIENCE says.
        """
        deadline = time.monotonic() + ADMISSION_PATIENCE
        while True:
            r = self.http.post(f"/api/v1/jobs/{job_id}/uploaded")
            wait = r.headers.get("Retry-After", "") if r.status_code in (429, 503) else ""
            if not wait.isdecimal() or time.monotonic() + int(wait) > deadline:
                break
            print(f"  not admitted yet, asking again in {wait} s: {r.json().get('detail')}")
            time.sleep(int(wait))
        r.raise_for_status()
        return r.json()

    def get(self, job_id: str) -> dict:
        r = self.http.get(f"/api/v1/jobs/{job_id}")
        r.raise_for_status()
        return r.json()

    def watch(self, job_id: str, timeout: float) -> dict:
        """Follow the job over SSE until it reaches a terminal state.

        Reads the same stream the web page will. Keepalive frames arrive as
        SSE comments (`: keepalive`) and are skipped -- they exist so that a
        proxy does not close a quiet connection, which would look exactly like
        a stalled analysis.
        """
        deadline = time.monotonic() + timeout
        with self.http.stream("GET", f"/api/v1/jobs/{job_id}/events") as r:
            if r.status_code in (429, 503):     # no stream to spare; the job itself still answers
                return self.poll(job_id, timeout)
            r.raise_for_status()
            for line in r.iter_lines():
                if time.monotonic() > deadline:
                    self._explain_timeout(job_id, timeout)
                if not line.startswith("data: "):
                    continue
                event = json.loads(line[6:])
                print(f"  -> {event['state']}")
                if event["state"] in TERMINAL:
                    return self.get(job_id)
        raise SystemExit("event stream closed before a terminal state")

    def _explain_timeout(self, job_id: str, timeout: float) -> None:
        """Say what the job was waiting on, not just that it waited.

        `timed out after 300.0s` cost an evening on 2026-08-24. The job was
        `queued` behind a backlog the whole time -- `fake_worker --once` claims
        the HEAD of the queue by queue_seq, not the job you just submitted, so
        each run drained an older entry while the new submission sat still.

        The API already knows this: `reserved_ahead` is in the detail response.
        Not printing it turned an ordinary queue into a mystery.
        """
        job = self.get(job_id)
        why = f"timed out after {timeout}s in state {job['state']!r}"
        if job.get("reserved_ahead"):
            why += ("\n  another job is reserved ahead of this one -- it is "
                    "queued, not stuck.\n  Drain the backlog (run the worker "
                    "without --once) or wait.")
        elif job["state"] == "queued":
            why += ("\n  nothing is ahead of it: no worker has claimed it. "
                    "Check a worker is running\n  and that its free_mib covers "
                    "this target's required_mib.")
        if job.get("queue_reason"):
            why += f"\n  queue_reason: {job['queue_reason']}"
        raise SystemExit(why)

    def poll(self, job_id: str, timeout: float) -> dict:
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            job = self.get(job_id)
            if job["state"] != last:
                print(f"  -> {job['state']}")
                last = job["state"]
            if job["state"] in TERMINAL:
                return job
            time.sleep(1.0)
        self._explain_timeout(job_id, timeout)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://127.0.0.1:8000")
    ap.add_argument("--file", required=True, type=pathlib.Path)
    ap.add_argument("--target-os", required=True,
                    choices=["ubuntu", "android", "windows"])
    ap.add_argument("--cacert",
                    help="CA bundle for the LAN path. REPLACES system trust "
                         "rather than adding to it, so do not pass it when "
                         "reaching the API through the Cloudflare tunnel -- "
                         "the public certificate would have no path to a root")
    ap.add_argument("--cert", help="client certificate, if the API requires one")
    ap.add_argument("--key", help="private key for --cert")
    ap.add_argument("--watch", action="store_true",
                    help="follow the job over SSE instead of polling")
    ap.add_argument("--wait", type=float, default=0.0, metavar="SECONDS",
                    help="wait for a terminal state; 0 exits after admission")
    ap.add_argument("--declare-size", type=int, metavar="BYTES",
                    help="declare a size other than the file's own, to check "
                         "that the server measures rather than believes")
    ap.add_argument("--drop-location",
                    choices=["desktop", "downloads", "home", "temp",
                             "appdata", "programdata"],
                    help="where in the guest to drop the sample; each guest "
                         "offers a subset (sandbox_platform/launch.py). "
                         "Default: the guest's own -- Desktop, or "
                         "/data/local/tmp on Android")
    ap.add_argument("--drop-subdir", metavar="PATH",
                    help="a subfolder under --drop-location, created in the "
                         "guest, e.g. tools/x64")
    ap.add_argument("--arguments", metavar="TEXT",
                    help="the sample's command line. Split into words like a "
                         "shell would (nothing expands) on Ubuntu and "
                         "Android; passed as typed on Windows")
    ap.add_argument("--launch-command", metavar="TEXT",
                    help="a line for the guest's shell (cmd.exe or sh) that "
                         "starts the sample instead of the normal launch; "
                         "{sample} in it is the sample's quoted path, e.g. "
                         "'rundll32.exe {sample},EntryPoint'. Not together "
                         "with --arguments")
    ap.add_argument("--archive-member", metavar="PATH",
                    help="--file is a ZIP or 7z: unpack all of it in the guest "
                         "and start this file of it")
    ap.add_argument("--archive-password", metavar="TEXT",
                    help="the archive's password, when it has one")
    ap.add_argument("--run-as", choices=["user", "admin"],
                    help="whose rights the sample starts with: the desktop's "
                         "user, or root on Ubuntu and 'Run as administrator' on "
                         "Windows. Default: the guest's own -- admin on Ubuntu "
                         "and Android, user on Windows")
    ap.add_argument("--gpu", action="store_const", const=True,
                    help="give the guest the analysis host's display card "
                         "(Windows only; waits while another VM has it)")
    ap.add_argument("--access-token", metavar="JWT",
                    help="Cloudflare Access token for the tunnel path. Get one "
                         "with: cloudflared access token -app=<api url>")
    args = ap.parse_args()

    if bool(args.cert) != bool(args.key):
        ap.error("--cert and --key go together")
    if not args.file.is_file():
        ap.error(f"{args.file} is not a file")

    s = Submitter(args.api, args.cacert,
                  (args.cert, args.key) if args.cert else None,
                  access_token=args.access_token)

    real = args.file.stat().st_size
    created = s.create(args.target_os, args.file.name,
                       args.declare_size or real,
                       drop_location=args.drop_location,
                       drop_subdir=args.drop_subdir,
                       arguments=args.arguments, use_gpu=args.gpu,
                       launch_command=args.launch_command,
                       archive_member=args.archive_member,
                       archive_password=args.archive_password,
                       run_as=args.run_as)
    job_id = created["job_id"]
    print(f"created {job_id} for {args.file.name} ({real} bytes)")

    s.upload(created, args.file)
    print(f"uploaded to {created['upload_url'].partition('?')[0]}")

    job = s.admit(job_id)
    print(f"admitted: state={job['state']} sha256={job['sha256']} "
          f"type={job['detected_type']!r}")
    if job["state"] == "rejected":
        print(f"rejected: {job['failure_reason']}")
        return 1

    if args.wait:
        job = s.watch(job_id, args.wait) if args.watch \
            else s.poll(job_id, args.wait)

    print(json.dumps(job, indent=2))
    return 0 if job["state"] in ("queued", "completed") else 1


if __name__ == "__main__":
    sys.exit(main())