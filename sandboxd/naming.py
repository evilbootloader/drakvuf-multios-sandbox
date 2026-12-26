"""What belongs to sandboxd, and what must never be touched.

Issue #41 (DRAFT-060).

**This module is the whole safety boundary of the startup sweep.** sandboxd
reclaims Dom0 on restart by destroying every clone it finds -- domains, LVM
snapshots, temp configs, capture processes -- because an analysis whose
orchestrator died has no timer watching it, no way to report how far it got,
and a disposable clone is not worth adopting. Retry is already an operator
decision on a NEW job id, so `interrupted` is the correct terminal state and
there is nothing to preserve.

The danger in that sentence is the word "every". These must survive any sweep:

    ubuntu            android            <- golden images
    ubuntu_sandbox    android_sandbox    <- templates the clones come from
    /dev/<vg>/ubuntu_sandbox             <- the LV a snapshot is taken OF
    <repo>/state/*.bak                   <- the saved memory images

Destroying a template means rebuilding it from the golden VM; destroying a
golden image means reinstalling the guest. CLAUDE.md forbids operating on them
at all without explicit instruction.

So the sweep never works from a list of things to spare -- a denylist is one
forgotten name away from deleting a template. It works from a positive match
on the clone grammar below, and anything that does not match is left alone
without needing to be recognised.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# `<origin>-<vlan>-clone`. Fixed since the beginning by the launcher pipeline
# that preceded sandboxd, and still relied on by network-setup.sh and every
# runbook, so it is an interface rather than an internal choice.
#
# The origin group is deliberately the SAME character class the old launcher
# validated its origin argument against ([A-Za-z0-9._-]), which means it can
# itself contain '-'. So the vlan and the "-clone" suffix are anchored from the RIGHT
# and the origin takes whatever is left: `a-b-3-clone` is origin `a-b`, vlan 3.
# A greedy left-to-right parse would read the origin as `a` and the vlan as
# `b`, fail the integer check, and silently decline to clean up a real clone.
_CLONE = re.compile(r"\A(?P<origin>[A-Za-z0-9._-]+)-(?P<vlan>[0-9]+)-clone\Z")

# 254 because the vlan is the third octet of <prefix>.<vlan>.0/24 -- above it
# there is no gateway. network-setup.sh caps there too; stated once here so the
# two cannot drift.
MAX_VLAN = 254
MIN_VLAN = 1


@dataclass(frozen=True)
class CloneName:
    origin: str
    vlan: int

    def __str__(self) -> str:
        return f"{self.origin}-{self.vlan}-clone"


def clone_name(origin: str, vlan: int) -> str:
    """The name the pipeline has produced since the beginning. One definition,
    used by both the builder and the sweep, so a clone can never be created
    under a name the sweep would not recognise as its own."""
    if not re.fullmatch(r"[A-Za-z0-9._-]+", origin):
        raise ValueError(
            f"origin domain name may contain only [A-Za-z0-9._-], got {origin!r}"
        )
    if not MIN_VLAN <= vlan <= MAX_VLAN:
        raise ValueError(
            f"vlan must be between {MIN_VLAN} and {MAX_VLAN} "
            f"(it is the third octet of the gateway address), got {vlan}"
        )
    return str(CloneName(origin, vlan))


def parse_clone(name: str) -> CloneName | None:
    """Recognise one of ours, or None.

    None is the safe answer and is what every non-clone gets: a golden image,
    a template, Dom0 itself, an operator's scratch domain. The caller destroys
    only what this returns a value for.
    """
    m = _CLONE.match(name)
    if not m:
        return None
    vlan = int(m.group("vlan"))
    if not MIN_VLAN <= vlan <= MAX_VLAN:
        # `x-999-clone` matches the shape but cannot be one of ours -- nothing
        # can allocate that vlan. Declining to touch it is correct: it is more
        # likely a human's domain named to look like a clone than a clone.
        return None
    return CloneName(m.group("origin"), vlan)


# --- what the platform is allowed to name ------------------------------------
#
# `job_id` and `submitted_filename` arrive in the claim response and are joined
# into Dom0 paths -- the results directory, the staging directory, and from
# there into `open(dest, "wb")` and `shutil.rmtree`, all as root. Neither was
# validated before 2026-08-31.
#
# `pathlib` does not make that safe. `Path(a) / b` neither normalises `..` nor
# resists an absolute `b`: `Path("/var/lib/x") / "/etc/cron.d/e"` is
# `/etc/cron.d/e`, and `.parent` of it is `/etc/cron.d`. So a lease naming
# `/etc/cron.d/pwn` writes attacker-chosen bytes into cron as root, and one
# naming `../../../..` hands that path to `rmtree`.
#
# The platform does validate this at submission and its own check is tight --
# but it is one check, on the other side of a network boundary, guarding a
# root-owned write on the machine the whole lab depends on. sandboxd already
# treats platform-supplied lease fields as untrusted for `egress_exit`
# (`stages._resolve_exit` refuses a name it did not declare); these are the
# same kind of value and get the same treatment.
_JOB_ID = re.compile(r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
                     r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")


def job_id_admissible(job_id: str) -> str:
    """A canonical UUID, or raise. It becomes a directory name under root."""
    if not isinstance(job_id, str) or not _JOB_ID.match(job_id):
        raise ValueError(
            f"job_id is not a UUID: {job_id!r}. It becomes a path component "
            f"on Dom0, so it is matched against a grammar rather than trusted."
        )
    return job_id


#: Bytes, as the platform counts them (`routers/jobs.py`, `_MAX_SAMPLE_NAME`).
MAX_SAMPLE_NAME = 512


def sample_name_admissible(name: str) -> str:
    """One safe path component, or raise.

    One rule with three live copies: this, `_reject_unsafe_filename` in the
    platform's `routers/jobs.py`, and `reject_unsafe_name` in the platform's
    `manifest.py`. That duplication is a real cost, deliberately paid -- the
    alternative is a root-owned `open()` on Dom0 whose only guard runs on
    another machine. The rule predates all three: it began as
    `sample_name_admissible()` in the C watcher that `sandboxd` replaced, added
    there when DRAFT-030 closed the watch-folder boundary.

    **Deliberately no wider than a path check.** `"`, `$`, a backtick and `;`
    stay admissible: a sample really can be called `a$(id).exe` and byte-exact
    delivery of that name is part of what is being analysed. What stops those
    hurting is the `sh -c '…' sh "$UNSAFE"` idiom in `guests.py`, not this.
    This rejects only what makes the name stop being a single component.
    """
    if not isinstance(name, str) or not name:
        raise ValueError(f"sample name must be a non-empty string, got {name!r}")
    if len(name.encode()) > MAX_SAMPLE_NAME:
        # The platform's own bound (`_MAX_SAMPLE_NAME`, bytes), repeated here
        # since 2026-11-03 so the three copies of the rule agree on it too: a
        # name the platform refuses must not be one this side would stage.
        raise ValueError(f"sample name exceeds {MAX_SAMPLE_NAME} bytes")
    if "/" in name or "\\" in name:
        raise ValueError(f"sample name contains a path separator: {name!r}")
    if name in (".", ".."):
        raise ValueError(f"sample name is a directory entry, not a file: {name!r}")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
        raise ValueError(f"sample name contains a control character: {name!r}")
    return name


# What NTFS refuses in a name; `:` would make an alternate data stream.
_NTFS_FORBIDDEN = frozenset('<>:"|?*')
# Names Windows maps to devices in every directory, with any extension
_NTFS_DEVICE = re.compile(r"\A(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(\..*)?\Z",
                          re.IGNORECASE)
#: Bytes in the whole path and in one name of it, and folders deep
MAX_ARCHIVE_PATH = 512
MAX_ARCHIVE_NAME = 255
MAX_ARCHIVE_DEPTH = 32


def archive_path(name: str, *, windows: bool) -> tuple[str, ...]:
    """A file's path inside a submitted archive as its parts, or raise.

    The platform's copy is `split_member` in `sandbox_platform/launch.py`;
    `test_unpack.py` runs one table of cases through both. The last part
    becomes the sample's name on Dom0, so everything `sample_name_admissible`
    refuses is refused here too. The rest is a path for the guest's `tar`.
    """
    if not isinstance(name, str) or not name:
        raise ValueError(f"path in the archive must be a non-empty string, got {name!r}")
    if len(name.encode("utf-8", "surrogatepass")) > MAX_ARCHIVE_PATH:
        raise ValueError(f"path in the archive exceeds {MAX_ARCHIVE_PATH} bytes")
    text = name.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    parts = tuple(text.split("/"))
    if len(parts) > MAX_ARCHIVE_DEPTH:
        raise ValueError(f"path in the archive is more than {MAX_ARCHIVE_DEPTH} folders deep")
    for part in parts:
        if part in ("", ".", ".."):
            raise ValueError(f"path in the archive is not a plain relative path: {name!r}")
        if len(part.encode("utf-8", "surrogatepass")) > MAX_ARCHIVE_NAME:
            raise ValueError(f"a name in the archive exceeds {MAX_ARCHIVE_NAME} bytes")
        if any(ord(c) < 0x20 or ord(c) == 0x7F or 0xD800 <= ord(c) < 0xE000 for c in part):
            raise ValueError(f"path in the archive contains a control character: {name!r}")
        if windows and (_NTFS_FORBIDDEN & set(part) or _NTFS_DEVICE.match(part)
                        or part[-1] in ". "):
            raise ValueError(f"Windows cannot hold a file of this name: {name!r}")
    return parts


def is_clone(name: str) -> bool:
    return parse_clone(name) is not None