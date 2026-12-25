"""The content rules on several processor cores, for large repositories.

Python runs one thread of its code at a time, so the rules run in worker processes: each gets a text and returns findings,
and touches nothing else. Starting them takes about a second, so they are started when the texts would take longer than that one
by one. That shows in what they are and not in their size alone: code is followed value by value and takes twenty times as long
as prose. When workers cannot be started (a sandbox without process rights), the same work is done here.
"""
from __future__ import annotations

import hashlib
import os

from . import progress
from .limits import Found, set_deep, taken
from .patterns import scan_text
from .policy import PRODUCT

MOST = 14              # processes
STARTING = 1.0         # seconds until workers give the first answers back
PIECE = 0.8            # seconds of work that travel together at most: small files share a trip
CODE, FIRST, PROSE, ORDERS = 5.5e-6, 11e-6, 0.3e-6, 2e-6  # seconds per character: code, code that runs by itself, all other text; a document read for its orders


class Seen:
    """The texts of a project in which the rules found nothing the last time, so that after one edit only the edited file is read by the
    rules again. A text is known by its whole content, its path and everything else its judgement depends on, and only hashes are kept.
    Whoever keeps them has to forget them when the rules change."""

    def __init__(self, known=()) -> None:
        self.known = set(known)
        self.used: set[str] = set()

    @staticmethod
    def key(job: tuple) -> str:
        h = hashlib.sha256(repr(job[1:]).encode("utf-8", "surrogatepass"))
        h.update(b"\0" + job[0].encode("utf-8", "surrogatepass"))
        return h.hexdigest()


def _with_parent() -> None:
    """In a worker: stop when the process that started it is gone. The guard stops a scan that takes too long."""
    import threading
    from multiprocessing import parent_process

    parent = parent_process()

    def wait() -> None:
        parent.join()
        os._exit(1)

    if parent is not None:
        threading.Thread(target=wait, daemon=True).start()


def _some(jobs: list[tuple]) -> list:
    """Findings per job (with what was left out), or the name of the error that a text caused."""
    out = []
    for text, rel, context, decode, siblings, delivered, serves in ((*job, False, None)[:7] for job in jobs):
        taken()
        set_deep(delivered)
        PRODUCT.clear()
        if delivered:  # what a package loads is no test, whatever its name says
            PRODUCT.add(rel)
        try:
            found = Found(scan_text(text, rel, context, decode=decode, siblings=siblings))
            found.notes = taken()
            if serves:
                from .surfaces.mcp import tool_texts

                found.tools = tool_texts(text, *serves)
            out.append(found)
        except Exception as err:  # noqa: BLE001 (reported per file by the caller)
            out.append(err.__class__.__name__)
    return out


def seconds(job: tuple) -> float:
    """About how long the rules need for a text."""
    return len(job[0]) * {"code": CODE, "autoexec": FIRST}.get(job[2], PROSE)


def workers_for(costs: list[float]) -> int:
    """How many processes to start for pieces of work that take so many seconds each; 1 when they would be done no sooner."""
    whole = sum(costs)
    workers = min(MOST, os.cpu_count() or 1, len(costs), round(whole / 0.35))
    return workers if workers > 1 and STARTING + max(whole / workers, max(costs)) < 0.75 * whole else 1


def scan_texts(jobs: list[tuple], *, parallel: bool = False, late=lambda: False, seen: Seen | None = None) -> list:
    """For each (text, path, context, decode, siblings[, delivered, what tool_texts needs]): its findings, the name of the error it caused, or None when late() said
    that the time was up before its turn."""
    if seen is not None:
        keys = [seen.key(job) for job in jobs]
        rest = [n for n, key in enumerate(keys) if key not in seen.known]
        results = [Found() for _ in jobs]
        for n, found in zip(rest, scan_texts([jobs[n] for n in rest], parallel=parallel, late=late), strict=True):
            results[n] = found
        seen.used.update(key for key, found in zip(keys, results, strict=True) if isinstance(found, Found) and not found and not found.notes and not found.tools)
        return results
    results: list = [None] * len(jobs)
    workers = workers_for([seconds(job) for job in jobs]) if parallel and jobs else 1
    if workers > 1:
        _spread(jobs, results, workers, late)
    for n, job in enumerate(jobs):
        if results[n] is None:
            if late():
                break
            results[n] = _some([job])[0]
            progress.tell("rules", n + 1, len(jobs))
    return results


_POOL: list = []  # workers that ahead() started and scan_texts() goes on with


def _started(workers: int):
    from concurrent.futures import ProcessPoolExecutor
    from multiprocessing import get_context

    try:
        return ProcessPoolExecutor(max_workers=workers, mp_context=get_context("spawn"), initializer=_with_parent)
    except (OSError, ImportError, NotImplementedError, ValueError):
        return None


def _orders_of(texts: list[str]) -> list:
    from .intent import orders

    out = []
    for text in texts:
        try:
            out.append(orders(text))
        except Exception:  # noqa: BLE001 (whoever asks for it meets the same error and reports it)
            out.append(None)
    return out


def ahead(texts: list[str]) -> None:
    """Begin to read documents for their orders while the main process goes through the folder. intent.orders() takes the answers from here."""
    from . import intent

    forget()
    texts = sorted(set(texts), key=len, reverse=True)
    if workers_for([len(text) * ORDERS for text in texts]) < 2 or (pool := _started(min(MOST, os.cpu_count() or 1))) is None:
        return  # a pool starts its processes one by one, as work comes: the rules may need more of them than the documents
    _POOL.append(pool)
    piece, cost = [], 0.0
    try:
        for n, text in enumerate(texts):
            piece.append(text)
            cost += len(text) * ORDERS
            if cost >= PIECE / 8 or n == len(texts) - 1:  # small ones: the main process waits for the piece that holds the text it is at
                future = pool.submit(_orders_of, piece)
                intent.AHEAD.update((said, (future, k)) for k, said in enumerate(piece))
                piece, cost = [], 0.0
    except (OSError, RuntimeError):
        intent.AHEAD.clear()


def forget() -> None:
    """Let go of answers and workers nobody asked for."""
    from . import intent

    intent.AHEAD.clear()
    while _POOL:
        _let_go(_POOL.pop())


def _let_go(pool, busy: bool = True) -> None:
    """busy: a worker may be in the middle of a very large text, which would keep the program from ending."""
    running = list((getattr(pool, "_processes", None) or {}).values()) if busy else []
    pool.shutdown(wait=False, cancel_futures=True)
    for worker in running:
        worker.terminate()


def _spread(jobs: list[tuple], results: list, workers: int, late) -> None:
    """Fill in what worker processes manage; whatever is left stays None."""
    from concurrent.futures import FIRST_COMPLETED, wait

    costs = {n: seconds(job) for n, job in enumerate(jobs) if results[n] is None}
    most, pieces, piece, cost = min(PIECE, sum(costs.values()) / (3 * workers)), [], [], 0.0
    for n in sorted(costs, key=lambda n: -costs[n]):  # the longest first, so that none is left for last
        piece.append(n)
        cost += costs[n]
        if cost >= most:
            pieces.append(piece)
            piece, cost = [], 0.0
    if piece:
        pieces.append(piece)
    from . import intent

    for future, _ in intent.AHEAD.values():
        future.cancel()  # what nobody has asked for by now is not needed
    pool = _POOL.pop() if _POOL else _started(workers)
    if pool is None:
        return
    waiting: dict = {}
    try:
        waiting = {pool.submit(_some, [jobs[n] for n in piece]): piece for piece in pieces}
        while waiting and not late():
            done, _ = wait(waiting, timeout=0.5, return_when=FIRST_COMPLETED)
            for future in done:
                for n, found in zip(waiting.pop(future), future.result(), strict=True):
                    results[n] = found
            progress.tell("rules", sum(found is not None for found in results), len(jobs))
    except (OSError, RuntimeError):  # workers that cannot start or were stopped (BrokenProcessPool is a RuntimeError)
        pass
    finally:
        _let_go(pool, busy=bool(waiting))  # the time is up when something still waits
