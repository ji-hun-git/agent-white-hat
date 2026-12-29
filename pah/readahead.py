"""Files read by several threads, and handed over one by one in the order they were asked for.

The first time a file is opened, the antivirus of the computer looks through it: on Windows some six milliseconds for each file of a
fresh clone, however small the file. One after another, that was most of the time that a scan of a few thousand files took. Threads
wait for it side by side. What is read, and in which order it is handed over, stays the same.
"""
from __future__ import annotations

from collections import deque

THREADS = 16
ALONE = 8  # files read without threads: a small folder is done before they have started
AHEAD = 128  # files, and
HELD = 64_000_000  # bytes that are read before their turn


def content(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


class Files:
    """`take(name, size, data, error)` is called once for each file: data is None when it could not be read, and error says why."""

    def __init__(self, take):
        self._take, self._waiting, self._held, self._pool, self._asked = take, deque(), 0, None, 0

    def __enter__(self) -> Files:
        return self

    def __exit__(self, *_) -> None:
        self.settle()
        if self._pool is not None:
            self._pool.shutdown()

    def read(self, name: str, path: str, size: int) -> None:
        self._asked += 1
        if self._pool is None and self._asked > ALONE:
            from concurrent.futures import ThreadPoolExecutor

            self._pool = ThreadPoolExecutor(THREADS)
        self._waiting.append((name, size, path if self._pool is None else self._pool.submit(content, path)))
        self._held += size
        while self._waiting and (self._pool is None or len(self._waiting) > AHEAD or self._held > HELD):
            self._next()

    def settle(self) -> None:
        """Hand over everything that was asked for so far."""
        while self._waiting:
            self._next()

    def _next(self) -> None:
        name, size, held = self._waiting.popleft()
        self._held -= size
        try:
            data = content(held) if isinstance(held, str) else held.result()
        except OSError as err:
            self._take(name, size, None, err)
        else:
            self._take(name, size, data, None)
