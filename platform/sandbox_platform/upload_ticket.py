"""The ticket in an upload's URL, which nginx checks before the object store sees any of the form.

Garage reads a form before it can check the form's signature, and one of 30,000
fields of a byte each, 1.7 MB and signed by nobody, ends the process (measured on
v2.4.1, 2026-12-30). So nginx has to know who was given an upload, and all it can
check is a hash over the URL: `secure_link` in platform/garage/objects.conf.

Who uses this: `objects.py` for every upload URL, `garage/conformance.py`, and
`make web_sandbox`, which runs it to write nginx's half. Only the standard
library, because the last one runs it as root.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sys


def key(secret: str) -> str:
    """What nginx and the API share, made from the store's own secret.

    So there is no second secret to keep or to rotate. It leads one way: who
    reads nginx's file can make tickets, and cannot sign for the store.
    """
    return hmac.new(secret.encode(), b"sandbox-platform upload ticket", hashlib.sha256).hexdigest()


def query(secret: str, job_id: object, until: int) -> str:
    """The query of an upload URL for this job, good until that second.

    Its form is nginx's to check, to the letter: change both or neither. MD5 is
    what `secure_link` computes. The key stands last, where knowing one ticket
    does not help to extend it to another.
    """
    digest = hashlib.md5(f"{until} {job_id} {key(secret)}".encode()).digest()
    return f"job={job_id}&until={until}&ticket={base64.urlsafe_b64encode(digest).rstrip(b'=').decode()}"


def nginx(secret: str) -> str:
    """The file objects.conf includes."""
    return ("# nginx's half of the upload tickets, made from S3_SECRET_KEY in api.env by\n"
            "# platform/sandbox_platform/upload_ticket.py. A secret: root's alone. With a\n"
            "# new S3 key every upload is refused until this is written again\n"
            "# (`make web_sandbox`, or platform/garage/README.md).\n"
            f'map "" $upload_ticket_key {{ default "{key(secret)}"; }}\n')


if __name__ == "__main__":
    # From the environment: an argument is in every process listing
    if not os.environ.get("S3_SECRET_KEY"):
        sys.exit("upload_ticket: S3_SECRET_KEY is not in the environment")
    sys.stdout.write(nginx(os.environ["S3_SECRET_KEY"]))
