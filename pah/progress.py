"""What a check is doing right now, told to whoever waits for it.

Only the command line listens, and only when a person sits at a terminal (screen.py). Everywhere else tell() does nothing.
"""
from __future__ import annotations

_listener = None


def listen(listener) -> None:
    """listener(stage, done, total) hears of every step from now on; None ends it."""
    global _listener
    _listener = listener


def tell(stage: str, done: int = 0, total: int = 0) -> None:
    if _listener is not None:
        _listener(stage, done, total)
