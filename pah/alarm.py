"""A check that holds the whole interpreter is ended from outside of it.

A regular expression that never comes to an end lets no other thread run, so a deadline that a thread watches goes by unseen: the agent gives
the hook up after its own time and lets the step through. The matcher does look for signals every few thousand steps, though only in the main
thread. So the checks of a hook run in the main thread, another thread watches their deadline and answers, and a little after it a timer of the
system raises a signal: on Unix the interval timer, on Windows a timer that calls raise() of the C library. Neither needs the interpreter.
"""
from __future__ import annotations

import _signal
import sys
import time

AGAIN = 0.2  # seconds until it is raised once more


class Stopped(BaseException):
    """Raised inside a check that ran past its time."""


class Alarm:
    """`with Alarm(seconds):` around a check in the main thread. Where the system has no such timer, the check runs without one."""

    def __init__(self, seconds: float):
        self.seconds, self.on, self.rung, self.off = seconds, False, False, lambda: None

    def _ring(self, *_) -> None:
        if not self.on:
            return
        if not self.rung:
            self.rung = True
            raise Stopped
        self.off()
        while True:  # the check caught the first one and went on: it waits here, without the interpreter, until the process ends
            time.sleep(60)

    def __enter__(self) -> Alarm:
        try:
            number = _signal.SIGTERM if sys.platform == "win32" else _signal.SIGALRM
            before = _signal.signal(number, self._ring)
            stop = _windows_timer(number, self.seconds) if sys.platform == "win32" else _unix_timer(self.seconds)
        except (ImportError, AttributeError, OSError, ValueError, TypeError):  # not in the main thread, or a Python without these parts
            return self

        def off() -> None:
            stop()
            _signal.signal(number, before if before is not None else _signal.SIG_DFL)

        self.on, self.off = True, off
        return self

    def __exit__(self, *_) -> None:
        self.on = False
        self.off()


def _unix_timer(seconds: float):
    _signal.setitimer(_signal.ITIMER_REAL, seconds, AGAIN)
    return lambda: _signal.setitimer(_signal.ITIMER_REAL, 0)


def _windows_timer(number: int, seconds: float):
    """The C module alone: the package `ctypes` around it takes twice as long to load, and a hook starts before every step."""
    import _ctypes

    if sys.maxsize < 2 ** 32:
        raise OSError("the timer of a 32-bit Windows calls its function in another way than raise() is written")

    class Pointer(_ctypes._SimpleCData):
        _type_ = "P"

    class Number(_ctypes._SimpleCData):
        _type_ = "L"

    class Call(_ctypes.CFuncPtr):
        _flags_, _restype_ = _ctypes.FUNCFLAG_CDECL, Number

    class Library:
        def __init__(self, name: str):
            self._handle = _ctypes.LoadLibrary(name, 0x800)  # from the folder of Windows and nowhere else

    system, timer = Library("kernel32.dll"), Pointer()
    call = Call(("raise", Library("ucrtbase.dll")))
    if not Call(("CreateTimerQueueTimer", system))(_ctypes.byref(timer), None, Pointer.from_buffer(call), Pointer(number),
                                                   Number(int(seconds * 1000)), Number(int(AGAIN * 1000)), Number(0x20)):  # WT_EXECUTEINTIMERTHREAD
        raise OSError("no timer")
    return lambda: Call(("DeleteTimerQueueTimer", system))(None, timer, Pointer(-1 & (2 ** 64 - 1)))  # waits for a call that is under way
