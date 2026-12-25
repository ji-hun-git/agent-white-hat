"""Answers that worker processes work out before the main process asks for them.

While it goes through a folder, the main process asks two things that take long: which orders a document holds, and whether code turns out
to be an MCP server once its disguises are undone. Both depend on the text alone, so other processes find them out meanwhile
(parallel.ahead), and answer() takes what is there.
"""
from __future__ import annotations

COST = {"orders": 2e-6, "server": 1.5e-6}  # seconds per character
WAIT = 0.03  # seconds: what takes no longer is done here rather than waited for
ASKED: dict[tuple[str, str, str], tuple] = {}  # (question, text, path) -> (future, which of its answers)


def answer(question: str, text: str, path: str, here):
    """What a worker found out, or here() when none was asked or has begun, when it met an error, and when waiting for it would take longer."""
    future, n = ASKED.get((question, text, path), (None, 0))
    if future is not None and (future.done() or future.running() and len(text) * COST[question] > WAIT):
        try:
            said = future.result()[n]
        except Exception:  # noqa: BLE001 (a worker that was stopped)
            said = None
        if said is not None:
            return said
    return here()
