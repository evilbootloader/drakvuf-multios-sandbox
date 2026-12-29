"""One tor for each analysis VLAN, restarted when a job that used it ends.

docs/architecture/networking.md, "`tor`: one process for each VLAN", has the design.

tor answers a lookup of a .onion name with an address of its own choosing and
maps that address back to the name for WHOEVER connects to it. The map belongs
to the process. A new circuit, a reload and the end of a job leave every entry
in it, and no isolation option divides it (tor 0.4.9.11, 2026-12-24). While all
clones shared one tor, a job could connect to a name another job had looked up,
and tell the addresses in use from the free ones, which tor refuses at once.

So a VLAN's tor is a process of its own, `drakvuf-tor@<vlan>.service`, and it
does not outlive the job: teardown restarts it before the VLAN can be leased
again. A restart returns when tor has its ports open. Nobody waits for more:
tor connects to its network while the next clone is made, and holds a
connection that comes sooner.

**systemd runs the processes; this decides which VLAN's may be used.** That one
listens is not enough to go by: a tor that could not be restarted still does,
with the last job's names in it.
"""

from __future__ import annotations

import logging
import time
from enum import Enum

from . import egress, timing

log = logging.getLogger("sandboxd.tor")

#: Seconds after its restart that a tor nobody used is given to a job as it is.
#: An older one is restarted first, before the clone's network is configured and
#: well before the sample starts. After an hour without traffic tor gives up its
#: circuits ("Tor has been idle for 3600 seconds"), and the first connections of
#: a clone then waited two minutes (2026-11-12, automation/torrc).
#: With a tor for each VLAN such an hour is the rule and not the exception.
#: UNMEASURED: that this removes the wait.
REFRESH_AFTER = 1800.0


class _State(Enum):
    FRESH = "restarted, and no job has used it since"
    USED = "a job uses it, or did and it was not restarted yet"
    FAILED = "the last restart did not work"


class Instances:
    """Which VLAN's tor a job may use. One per daemon: jobs share it.

    A VLAN that is not in here has not been restarted by this daemon, so what
    its tor holds is not known. No lock: a VLAN's entry is written by the one
    job that holds the VLAN, and by the daemon while no job can get it.
    """

    def __init__(self) -> None:
        self._state: dict[int, _State] = {}
        self._restarted: dict[int, float] = {}

    def restart(self, runner, vlan: int) -> bool:
        """Empty this VLAN's tor. Never raises: teardown calls it."""
        # First, so that nothing below can leave it usable
        self._state[vlan] = _State.FAILED
        try:
            for argv in egress.argv_tor_restart(vlan):
                done = runner.run(argv, timeout=timing.CLEANUP_BUDGET, what="tor restart")
        except Exception as exc:  # noqa: BLE001 - see above
            why = f"{type(exc).__name__}: {exc}"
        else:
            if done.ok:
                self._state[vlan] = _State.FRESH
                self._restarted[vlan] = time.monotonic()
                log.info("vlan %d: its tor was restarted in %.1f s", vlan, done.duration)
                return True
            why = (f"no answer in {timing.CLEANUP_BUDGET:.0f} s" if done.timed_out
                   else done.stderr.strip()[-400:] or f"exit {done.returncode}")
        log.error("vlan %d: its tor (%s) could not be restarted: %s. No job on "
                  "this VLAN gets tor until a restart works; the next one that "
                  "asks for tor tries again. `make sandboxd` installs the unit; "
                  "`journalctl -u %s` has what tor said.",
                  vlan, egress.tor_unit(vlan), why, egress.tor_unit(vlan))
        return False

    def take(self, runner, vlan: int, exit_: egress.Exit) -> str | None:
        """Give this VLAN's tor to a job. None, or why it cannot have it: the
        text goes on the job, so what systemd said is in the log only."""
        def down() -> str | None:
            return egress.dependency_reason(exit_, vlans=(vlan,))

        if (self._state.get(vlan) is not _State.FRESH
                or time.monotonic() - self._restarted[vlan] > REFRESH_AFTER
                or down()):
            if not self.restart(runner, vlan):
                # Read on the job as "... at launch; ran with no network instead"
                return (f"an earlier job's addresses may still be in the tor of "
                        f"VLAN {vlan}, which could not be restarted")
            if reason := down():
                return reason
        self._state[vlan] = _State.USED
        log.info("vlan %d: its tor goes to a job %.0f s after its restart", vlan,
                 time.monotonic() - self._restarted[vlan])
        return None

    def give_back(self, runner, vlan: int) -> dict | None:
        """At a clone's teardown, after its rules and the clone are gone:
        nothing can put an entry into the new process. Nothing happens for a
        job that did not use tor.

        Returns a line for the report's `incomplete` when the tor ended during
        the job, which a sample can bring about (MemoryMax in the unit): what
        it had open was lost, and must not read as a server that hung up."""
        if self._state.get(vlan) is not _State.USED:
            return None
        ended = 0
        try:
            ended = int(runner.run(egress.argv_tor_ended(vlan), what="tor state",
                                   timeout=timing.CLEANUP_BUDGET).stdout)
        except Exception as exc:  # noqa: BLE001 - teardown never raises
            log.warning("vlan %d: not known whether its tor ended during the "
                        "job: %s: %s", vlan, type(exc).__name__, exc)
        self.restart(runner, vlan)
        if not ended:
            return None
        log.warning("vlan %d: its tor ended %d time(s) during the job", vlan, ended)
        return {"what": "the sample's connections through tor", "limit": None, "count": ended,
                "why": "its tor ended during the run, at its memory limit or by a "
                       "fault, and was started again: what was open then was lost"}

    def failed(self) -> set[int]:
        """VLANs to give to jobs that do not need tor, while there are others."""
        return {vlan for vlan, state in list(self._state.items())
                if state is _State.FAILED}
