"""Telling a tool that is stuck from one that is merely busy or slow.

A scanner may work for an hour and print nothing, and it may stop working and stay. The
watchdog looks at one process of a tool and says when it has got stuck, in one of three ways:

* it hangs: no output, and next to no CPU time or input and output;
* it reports its progress (nuclei, ffuf), and that has all but stopped;
* it is busy and has printed nothing for longer than the tool ever should: a loop.

It only judges. :func:`cyberfw.pipeline.executor.run_stage` asks it now and then, stops the
process it calls stuck, and keeps what that one had found.
"""

from __future__ import annotations

import sys
import time
from collections import deque
from collections.abc import Callable

from cyberfw.pipeline.processes import Usage

__all__ = ["Watchdog"]

#: Below this share of one core, and this many reads and writes a second, a process does
#: nothing. Measured: nmap waiting for a port that never answers does 1.6 things a second on
#: Windows and 0.2 on Linux, a scanner held to one connection a second 6 and 2 to 3.
_IDLE_CPU = 0.01
_IDLE_IO = 3.0 if sys.platform == "win32" else 1.0

#: Where the system does not count reads and writes, CPU time has to tell alone: any of it.
_IDLE_CPU_ALONE = 0.001

#: Progress slower than this share of the process's own best pace is none: what a scan
#: crawls at when only requests that never end are left. Low, for a scan slows down a
#: hundredfold over an address that does not answer, and picks up again.
_STANDSTILL = 0.005


def _minutes(seconds: float) -> str:
    return f"{seconds / 60:.0f} min" if seconds >= 90 else f"{seconds:.0f} s"


class Watchdog:
    """Watches one process. ``stall`` is how many seconds without a sign of life make it
    stuck, ``quiet`` how long it may work without printing anything."""

    def __init__(self, stall: float, quiet: float, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._stall = stall
        self._quiet = max(quiet, stall)
        self._clock = clock
        #: How often :meth:`check` wants to be called.
        self.interval = min(10.0, max(stall / 10, 0.05))
        now = clock()
        self._checked = now
        self._heard = now  # the last output
        self._active = now  # the last sign of life of any kind
        self._usage: tuple[float, Usage] | None = None
        #: What the tool said of its progress, back to the start of the window, a mark each
        #: ``_span`` seconds. A pace is measured from one mark to the next and never over less:
        #: two reports read at once after a hiccup would make it thousands of times too high.
        self._marks: deque[tuple[float, int]] = deque()
        self._span = stall / 10
        self._best = 0.0
        self._done = self._total = 0
        self._moved = now  # when ``_done`` last changed

    def heard(self) -> None:
        """The process printed something."""
        self._heard = self._active = self._clock()

    def progress(self, done: int, total: int) -> None:
        """The process said how far it has got. Saying so is no output: a stuck one goes on
        repeating the same number."""
        now = self._clock()
        if done < self._done:  # it counts something else now
            self._marks.clear()
            self._best = 0.0
        if done != self._done or not self._marks:
            self._moved = now
        self._done, self._total = done, total
        if not self._marks:
            self._marks.append((now, done))
            return
        then, before = self._marks[-1]
        if now - then >= self._span:
            self._best = max(self._best, (done - before) / (now - then))
            self._marks.append((now, done))

    def check(self, usage: Usage | None) -> str | None:
        """Why the process is stuck, or ``None``. ``usage`` is what it has used so far;
        ``None`` where the system does not tell: only its output counts then."""
        now = self._clock()
        if now - self._checked > max(30.0, 5 * self.interval):
            # The computer slept, or cyberfw was paused along with its tools.
            self._restart(now)
        self._checked = now
        self._note(now, usage)
        if self._marks:
            return self._standstill(now)
        if now - self._active >= self._stall:
            return f"it hung: no output and next to no activity for {_minutes(now - self._active)}"
        if now - self._heard >= self._quiet:
            return f"it has been busy for {_minutes(now - self._heard)} without printing anything, as in an endless loop"
        return None

    def _restart(self, now: float) -> None:
        self._heard = self._active = now
        self._usage = None
        self._moved = now
        if self._marks:
            self._marks.clear()
            self._marks.append((now, self._done))

    def _note(self, now: float, usage: Usage | None) -> None:
        if usage is None:
            self._active = now
            return
        if self._usage is not None:
            then, before = self._usage
            passed = now - then
            if passed <= 0:
                return
            # A child that ended may take its counters along: less than before is a change too.
            cpu = abs(usage.cpu - before.cpu) / passed
            if usage.io is None or before.io is None:
                alive = cpu >= _IDLE_CPU_ALONE
            else:
                alive = cpu >= _IDLE_CPU or abs(usage.io - before.io) / passed >= _IDLE_IO
            if alive:
                self._active = now
        self._usage = (now, usage)

    def _standstill(self, now: float) -> str | None:
        while len(self._marks) > 1 and self._marks[1][0] <= now - self._stall:
            self._marks.popleft()
        if now - self._heard < self._stall:  # it still finds things
            return None
        where = f"{self._done:,} of {self._total:,}"
        if now - self._moved >= self._stall:
            return f"its progress stopped for {_minutes(now - self._moved)} at {where}"
        then, before = self._marks[0]
        if now - then < self._stall or (self._done - before) / (now - then) > self._best * _STANDSTILL:
            return None
        return f"its progress all but stopped for {_minutes(now - then)}, at {where}"
