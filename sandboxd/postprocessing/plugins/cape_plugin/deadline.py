"""A limit on the time of one piece of the postprocessing: a signature, a module.

The child has one budget for all it does (timing.POSTPROCESS_BUDGET), and one
that reaches it is killed before its report is written. A sample chooses the
strings a signature's pattern goes over, so each piece runs under a limit of
its own and costs its own result.

A timer signal, because the slow place is mostly inside one `re.search`: it
comes back to no loop that could look at a clock, and lets no other thread
run. `re` looks for signals itself, but only every 4096 of its steps, and one
step of a `.*` is the rest of the line. A search that begins again at every
character of a line of 64 K is ended 0.2 s after its time, of a megabyte 9 s
(2026-12-24, Python 3.12.16): what goes into a pattern needs a bound as well.
"""
from __future__ import annotations

import signal
import threading
import time


class TimeUp(BaseException):
    """No Exception: signatures and modules catch those around their own work."""


class Watch:
    """`with Watch() as watch: watch.run(seconds, call, *args)`.

    One timer ticks for as long as the `with` lasts and `run` only sets what
    it is compared with: a signature is called once for each call of the
    trace. In the main thread, where a process's signals arrive; in another
    one nothing is ended early but what has no time left at its start."""

    TICK = 0.25

    def __init__(self) -> None:
        #: When everything has to be over (time.monotonic), whatever `run` was given
        self.end = float("inf")
        self._until = None
        self._ticks = False
        self._before = None

    def __enter__(self) -> "Watch":
        if threading.current_thread() is threading.main_thread():
            self._before = signal.signal(signal.SIGALRM, self._tick)
            self._ticks = True
            signal.setitimer(signal.ITIMER_REAL, self.TICK, self.TICK)
        return self

    def __exit__(self, *exc) -> None:
        if self._ticks:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, self._before or signal.SIG_DFL)
            self._ticks = False

    def _tick(self, *_) -> None:
        # Again at the next tick if something swallowed it (a bare `except:`)
        if self._until is not None and time.monotonic() > self._until:
            raise TimeUp("stopped, its time was up")

    def over(self) -> bool:
        return time.monotonic() > self.end

    def run(self, seconds: float, call, *args):
        """`call(*args)`; TimeUp when it takes longer, or `end` has come."""
        now = time.monotonic()
        if now > self.end:
            raise TimeUp("not run, the time for all of them was up")
        try:
            self._until = min(now + seconds, self.end)
            try:
                return call(*args)
            finally:
                self._until = None
        except TimeUp:
            self._until = None      # a tick may have come before the line above
            raise
