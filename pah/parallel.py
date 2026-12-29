"""The content rules on several processor cores, for large repositories.

Python runs one thread of its code at a time, so the rules run in worker processes: each gets a text and returns findings,
and touches nothing else. Starting them takes about a second, so they are started when the texts would take longer than that one
by one. That shows in what they are and not in their size alone: code is followed value by value and takes twenty times as long
as prose. When workers cannot be started (a sandbox without process rights), the same work is done here.

They begin before their turn, while the main process still goes through the folder: with what it is going to ask on the way, and with the
rules, for what each file will most probably be judged as. An answer counts only when everything it depends on came true.
"""
from __future__ import annotations

import hashlib
import os

from . import foreseen, progress
from .limits import Found, set_deep, taken
from .patterns import scan_text
from .policy import PRODUCT

MOST = 14              # processes
STARTING = 1.0         # seconds until workers give the first answers back
PIECE = 0.8            # seconds of work that travel together at most: small files share a trip
CODE, FIRST, PROSE = 5.5e-6, 11e-6, 0.3e-6  # seconds per character: code, code that runs by itself, all other text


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
            found = Found(scan_text(text, rel, context, decode=decode, siblings=siblings) if context else ())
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


def _depends_on(job: tuple) -> tuple | None:
    """Everything that the findings of a text depend on. None for a job without rules."""
    text, rel, context, decode, siblings, delivered = (*job, False)[:6]
    return (rel, context, decode, delivered, text, None if siblings is None else tuple(siblings.items())) if context else None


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
    # Where a text is being judged already, only what it tells a model as a tool is left to look for: a job without a context.
    files, tools = len(jobs), {n: job for n, job in enumerate(jobs) if job[6:] and job[6] and _depends_on(job) in EARLY}
    jobs = [*(job[:6] if n in tools else job for n, job in enumerate(jobs)), *((*job[:2], None, False, None, *job[5:]) for job in tools.values())]
    results: list = [None] * len(jobs)
    if parallel and jobs and (_POOL or workers_for([seconds(job) for job in jobs]) > 1):
        _spread(jobs, results, files, late)
    for n, job in enumerate(jobs):
        if results[n] is None:
            if late():
                break
            results[n] = _some([job])[0]
            progress.tell("rules", min(n + 1, files), files)
    for n, said in zip(tools, results[files:], strict=True):
        if isinstance(results[n], Found) and isinstance(said, Found):
            results[n].tools = said.tools
        elif isinstance(results[n], Found):
            results[n] = said  # the name of its error, or None when the time was up
    return results[:files]


_POOL: list = []  # workers that ahead() or early() started and scan_texts() goes on with
EARLY: dict[tuple, tuple] = {}  # texts that workers judge before their turn: what the findings depend on -> (future, which of its answers)


def _started(workers: int):
    from concurrent.futures import ProcessPoolExecutor
    from multiprocessing import get_context

    try:
        return ProcessPoolExecutor(max_workers=workers, mp_context=get_context("spawn"), initializer=_with_parent)
    except (OSError, ImportError, NotImplementedError, ValueError):
        return None


def _answers(question: str, texts: list[tuple[str, str]]) -> list:
    from .intent import read_orders
    from .surfaces.mcp import in_disguise

    out = []
    for text, path in texts:
        try:
            out.append(read_orders(text) if question == "orders" else in_disguise(text, path))
        except Exception:  # noqa: BLE001 (whoever asks for it meets the same error and reports it)
            out.append(None)
    return out


def ahead(asked: dict[str, list[tuple[str, str]]], later: list[float] = ()) -> None:
    """Begin with what the main process is going to ask while it goes through the folder, {question: [(text, path)]}. foreseen.answer() takes the answers from
    here. later: the seconds that the rules will take for each text, for which the same workers are needed anyway."""
    forget()
    costs = [len(text) * foreseen.COST[question] for question, texts in asked.items() for text, _ in texts]
    if workers_for([*costs, *later]) < 2 or (pool := _started(min(MOST, os.cpu_count() or 1))) is None:
        return  # a pool starts its processes one by one, as work comes
    _POOL.append(pool)
    try:
        for question, texts in asked.items():
            piece, cost, texts = [], 0.0, sorted(set(texts), key=lambda t: (-len(t[0]), t[1]))
            for n, (text, path) in enumerate(texts):
                piece.append((text, path))
                cost += len(text) * foreseen.COST[question]
                if cost >= PIECE / 8 or n == len(texts) - 1:  # small ones: the main process waits for the piece that holds the text it is at
                    future = pool.submit(_answers, question, piece)
                    foreseen.ASKED.update(((question, *one), (future, k)) for k, one in enumerate(piece))
                    piece, cost = [], 0.0
    except (OSError, RuntimeError):
        foreseen.ASKED.clear()


def early(jobs: list[tuple], seen: Seen | None = None) -> None:
    """Begin with the rules for texts that will probably be judged like this. scan_texts() takes the answers for which that came true."""
    jobs = [job for job in jobs if seen is None or seen.key(job) not in seen.known]
    costs = {n: seconds(job) for n, job in enumerate(jobs)}
    if not _POOL:
        if (workers := workers_for(list(costs.values()))) < 2 or (pool := _started(workers)) is None:
            return
        _POOL.append(pool)
    try:
        for piece in _pieces(costs):
            future = _POOL[0].submit(_some, [jobs[n] for n in piece])
            EARLY.update((_depends_on(jobs[n]), (future, k)) for k, n in enumerate(piece))
    except (OSError, RuntimeError):
        EARLY.clear()


def _pieces(costs: dict[int, float]) -> list[list[int]]:
    """Which jobs travel together, the longest first, so that none is left for last. Little work makes few pieces, and a pool starts no more processes than that."""
    most, pieces, piece, cost = min(PIECE, sum(costs.values()) / (3 * workers_for(list(costs.values())))), [], [], 0.0
    for n in sorted(costs, key=lambda n: -costs[n]):
        piece.append(n)
        cost += costs[n]
        if cost >= most:
            pieces.append(piece)
            piece, cost = [], 0.0
    return [*pieces, piece] if piece else pieces


def _begun(jobs: list[tuple]) -> dict:
    """What workers have judged or are judging right now: {future: [(job, which of its answers)]}. What was not needed after all is let go, and so is
    what has not been started: it is handed out again together with the rest."""
    wanted: dict = {future: [] for future, _ in EARLY.values()}
    for n, job in enumerate(jobs):
        if found := EARLY.pop(_depends_on(job), None):
            wanted[found[0]].append((n, found[1]))
    EARLY.clear()
    return {future: some for future, some in wanted.items() if not future.cancel() and some}


def forget() -> None:
    """Let go of answers and workers nobody asked for."""
    foreseen.ASKED.clear()
    EARLY.clear()
    while _POOL:
        _let_go(_POOL.pop())


def _let_go(pool, busy: bool = True) -> None:
    """busy: a worker may be in the middle of a very large text, which would keep the program from ending."""
    running = list((getattr(pool, "_processes", None) or {}).values()) if busy else []
    pool.shutdown(wait=False, cancel_futures=True)
    for worker in running:
        worker.terminate()


def _spread(jobs: list[tuple], results: list, files: int, late) -> None:
    """Fill in what worker processes manage; whatever is left stays None. The first jobs are one for each of so many files."""
    from concurrent.futures import FIRST_COMPLETED, wait

    before = {future for future, _ in (*foreseen.ASKED.values(), *EARLY.values())}
    for future, _ in foreseen.ASKED.values():
        future.cancel()  # what nobody has asked for by now is not needed
    waiting = _begun(jobs)
    under_way = {n for some in waiting.values() for n, _ in some}
    costs = {n: seconds(job) for n, job in enumerate(jobs) if n not in under_way}
    pool = _POOL.pop() if _POOL else _started(workers_for(list(costs.values())))
    if pool is None:
        return
    try:
        for piece in _pieces(costs):
            waiting[pool.submit(_some, [jobs[n] for n in piece])] = [(n, k) for k, n in enumerate(piece)]
        while waiting and not late():
            done, _ = wait(waiting, timeout=0.5, return_when=FIRST_COMPLETED)
            for future in done:
                found = future.result()
                for n, k in waiting.pop(future):
                    results[n] = found[k]
            progress.tell("rules", sum(found is not None for found in results[:files]), files)
    except (OSError, RuntimeError):  # workers that cannot start or were stopped (BrokenProcessPool is a RuntimeError)
        pass
    finally:
        _let_go(pool, busy=not all(future.done() for future in (*before, *waiting)))
