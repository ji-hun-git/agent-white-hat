"""Lines that several hooks add to one file at the same moment.

An agent that takes three steps at once starts three hooks, and each of them notes its step. On Windows a file opened for appending is written in
two moves, to the end and then the line, and whoever comes in between writes over the first: a step would be missing from the record of a session,
as if somebody had cut it. A handle that may do nothing but append has no such gap, and neither has a single write() elsewhere.
"""
from __future__ import annotations

import os
from pathlib import Path


def append(path: Path, data: bytes) -> None:
    fd = _opened(str(path))
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def _opened(path: str) -> int:
    if os.name == "nt":
        try:
            import _winapi
            import msvcrt

            only_append, shared, open_or_create, normal = 0x4, 0x7, 4, 0x80
            return msvcrt.open_osfhandle(_winapi.CreateFile(path, only_append, shared, 0, open_or_create, normal, 0), 0)
        except (ImportError, AttributeError):  # another Python than the usual one
            pass
    return os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o666)
